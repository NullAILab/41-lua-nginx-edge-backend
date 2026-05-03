"""
Edge Gateway application.

Middleware chain (applied in order):
  1. RequestLogger — record all requests
  2. WAF — block SQLi, XSS, path traversal, command injection, SSRF
  3. JWT Auth — verify Bearer token on protected routes
  4. Rate Limiter — per-IP sliding window
  5. Response Cache — serve cached GET responses
  6. Router → CRUD handlers

Provides:
  EdgeApp.handle_request(Request) -> Response
  EdgeApp.wsgi_app — WSGI-compatible entry point
"""

from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from src.auth import JWTAuth
from src.cache import ResponseCache
from src.crud import CRUDError, UserStore
from src.logger import RequestLogger
from src.ratelimit import RateLimiter
from src.router import Router
from src.waf import WAF


# ---------------------------------------------------------------------------
# Request / Response primitives
# ---------------------------------------------------------------------------

@dataclass
class Request:
    method: str
    path: str
    query: str = ""
    body: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    client_ip: str = "127.0.0.1"

    def get_header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    @property
    def content_type(self) -> str:
        return self.get_header("content-type")

    def json_body(self) -> dict:
        if not self.body:
            return {}
        try:
            return json.loads(self.body)
        except json.JSONDecodeError:
            raise ValueError("Invalid JSON body")


@dataclass
class Response:
    status: int
    body: Any
    headers: Dict[str, str] = field(default_factory=dict)
    cache_hit: bool = False

    def to_json_response(self) -> "Response":
        if not isinstance(self.body, str):
            body = json.dumps(self.body)
        else:
            body = self.body
        headers = {**self.headers, "Content-Type": "application/json"}
        return Response(status=self.status, body=body, headers=headers,
                        cache_hit=self.cache_hit)

    @classmethod
    def ok(cls, data: Any, status: int = 200) -> "Response":
        return cls(status=status, body=data).to_json_response()

    @classmethod
    def error(cls, message: str, status: int = 400) -> "Response":
        return cls(status=status, body={"error": message}).to_json_response()

    @classmethod
    def not_found(cls) -> "Response":
        return cls.error("not found", 404)

    @classmethod
    def method_not_allowed(cls) -> "Response":
        return cls.error("method not allowed", 405)


# ---------------------------------------------------------------------------
# Protected routes (require JWT)
# ---------------------------------------------------------------------------

_PROTECTED_PREFIXES: Set[str] = {"/api/users"}


def _requires_auth(path: str) -> bool:
    for prefix in _PROTECTED_PREFIXES:
        if path.startswith(prefix):
            return True
    return False


# ---------------------------------------------------------------------------
# Edge Application
# ---------------------------------------------------------------------------

class EdgeApp:
    """
    Edge gateway with WAF, JWT auth, rate limiting, caching, and CRUD API.

    All components are injectable for testing.
    """

    def __init__(
        self,
        secret: str = "change-me",
        rate_limit: int = 100,
        rate_window: float = 60.0,
        cache_ttl: float = 30.0,
        waf_enabled: bool = True,
        auth_enabled: bool = True,
        clock: Callable[[], float] = time.time,
    ):
        self._clock = clock
        self.waf = WAF(enabled=waf_enabled)
        self.auth = JWTAuth(secret=secret, clock=clock)
        self.limiter = RateLimiter(limit=rate_limit, window_seconds=rate_window,
                                   clock=clock)
        self.cache = ResponseCache(default_ttl=cache_ttl, clock=clock)
        self.store = UserStore(clock=clock)
        self.logger = RequestLogger(clock=clock)
        self.router = Router()
        self._auth_enabled = auth_enabled
        self._register_routes()

    # ------------------------------------------------------------------
    # Route handlers
    # ------------------------------------------------------------------

    def _register_routes(self) -> None:
        r = self.router

        @r.get("/api/users")
        def list_users(req: Request, params: dict) -> Response:
            return Response.ok(self.store.get_all())

        @r.post("/api/users")
        def create_user(req: Request, params: dict) -> Response:
            try:
                data = req.json_body()
            except ValueError:
                return Response.error("invalid JSON", 400)
            try:
                user = self.store.create(data)
                self.cache.invalidate("/api/users")
                return Response.ok(user, 201)
            except CRUDError as e:
                return Response.error(str(e), e.status)

        @r.get("/api/users/:id")
        def get_user(req: Request, params: dict) -> Response:
            try:
                user = self.store.get(int(params["id"]))
                return Response.ok(user)
            except (ValueError, KeyError):
                return Response.error("invalid id", 400)
            except CRUDError as e:
                return Response.error(str(e), e.status)

        @r.put("/api/users/:id")
        def update_user(req: Request, params: dict) -> Response:
            try:
                data = req.json_body()
            except ValueError:
                return Response.error("invalid JSON", 400)
            try:
                user = self.store.update(int(params["id"]), data)
                self.cache.invalidate("/api/users")
                return Response.ok(user)
            except (ValueError, KeyError):
                return Response.error("invalid id", 400)
            except CRUDError as e:
                return Response.error(str(e), e.status)

        @r.delete("/api/users/:id")
        def delete_user(req: Request, params: dict) -> Response:
            try:
                self.store.delete(int(params["id"]))
                self.cache.invalidate("/api/users")
                return Response.ok({"deleted": True})
            except (ValueError, KeyError):
                return Response.error("invalid id", 400)
            except CRUDError as e:
                return Response.error(str(e), e.status)

        @r.get("/health")
        def health(req: Request, params: dict) -> Response:
            return Response.ok({
                "status": "ok",
                "users": self.store.count(),
                "cache_entries": self.cache.size(),
            })

    # ------------------------------------------------------------------
    # Middleware pipeline
    # ------------------------------------------------------------------

    def handle_request(self, req: Request) -> Response:
        t0 = self._clock()

        # 1. WAF
        waf_result = self.waf.check_request(
            method=req.method,
            path=req.path,
            query=req.query,
            body=req.body,
            headers=req.headers,
        )
        if not waf_result.allowed:
            resp = Response.error(
                f"blocked: {waf_result.threat_type.value}", 403
            )
            self._log(req, resp, t0, waf_blocked=True)
            return resp

        # 2. JWT auth on protected routes
        if self._auth_enabled and _requires_auth(req.path):
            auth_header = req.get_header("Authorization")
            token = self.auth.extract_bearer(auth_header)
            if token is None:
                resp = Response.error("missing or invalid Authorization header", 401)
                self._log(req, resp, t0)
                return resp
            result = self.auth.validate(token)
            if not result.valid:
                resp = Response.error(f"unauthorized: {result.error}", 401)
                self._log(req, resp, t0)
                return resp

        # 3. Rate limiting (per client IP)
        rl_result = self.limiter.check(req.client_ip)
        if not rl_result.allowed:
            resp = Response(
                status=429,
                body=json.dumps({
                    "error": "too many requests",
                    "retry_after": round(rl_result.retry_after, 1),
                }),
                headers={
                    "Content-Type": "application/json",
                    "Retry-After": str(int(rl_result.retry_after) + 1),
                    "X-RateLimit-Limit": str(rl_result.limit),
                    "X-RateLimit-Remaining": "0",
                },
            )
            self._log(req, resp, t0, rate_limited=True)
            return resp

        # 4. Cache (GET only)
        cache_key = f"{req.method}:{req.path}:{req.query}"
        if req.method == "GET":
            cached = self.cache.get(cache_key)
            if cached is not None:
                resp = Response(
                    status=cached.status,
                    body=cached.body,
                    headers={**cached.headers, "X-Cache": "HIT"},
                    cache_hit=True,
                )
                self._log(req, resp, t0, cache_hit=True)
                return resp

        # 5. Route dispatch
        match = self.router.match(req.method, req.path)
        if match is None:
            resp = Response.not_found()
            self._log(req, resp, t0)
            return resp

        resp = match.handler(req, match.params)

        # 6. Store successful GET in cache
        if req.method == "GET" and resp.status == 200:
            self.cache.set(
                cache_key,
                resp.body,
                status=resp.status,
                headers=resp.headers,
            )
            resp.headers["X-Cache"] = "MISS"

        self._log(req, resp, t0)
        return resp

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _log(
        self,
        req: Request,
        resp: Response,
        t0: float,
        waf_blocked: bool = False,
        rate_limited: bool = False,
        cache_hit: bool = False,
    ) -> None:
        latency_ms = (self._clock() - t0) * 1000
        self.logger.log(
            method=req.method,
            path=req.path,
            status=resp.status,
            ip=req.client_ip,
            latency_ms=latency_ms,
            user_agent=req.get_header("user-agent"),
            waf_blocked=waf_blocked,
            rate_limited=rate_limited,
            cache_hit=cache_hit or resp.cache_hit,
        )

    # ------------------------------------------------------------------
    # WSGI adapter
    # ------------------------------------------------------------------

    def wsgi_app(self, environ: dict, start_response):
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")
        query = environ.get("QUERY_STRING", "")
        content_length = int(environ.get("CONTENT_LENGTH") or 0)
        body = environ["wsgi.input"].read(content_length).decode("utf-8", errors="replace")
        headers = {
            k[5:].replace("_", "-").lower(): v
            for k, v in environ.items()
            if k.startswith("HTTP_")
        }
        if "CONTENT_TYPE" in environ:
            headers["content-type"] = environ["CONTENT_TYPE"]
        client_ip = environ.get("REMOTE_ADDR", "127.0.0.1")

        req = Request(
            method=method,
            path=path,
            query=query,
            body=body,
            headers=headers,
            client_ip=client_ip,
        )
        resp = self.handle_request(req)

        body_bytes = resp.body.encode() if isinstance(resp.body, str) else json.dumps(resp.body).encode()
        headers_list = [(k, v) for k, v in resp.headers.items()]
        headers_list.append(("Content-Length", str(len(body_bytes))))
        start_response(f"{resp.status} {'OK' if resp.status == 200 else 'Error'}",
                       headers_list)
        return [body_bytes]
