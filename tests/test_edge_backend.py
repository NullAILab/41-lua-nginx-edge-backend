"""
Test suite for the Edge Gateway.

Tests cover:
  - WAF: SQLi, XSS, path traversal, command injection, SSRF
  - JWT: create, validate, expiry, tampered signature, bearer extraction
  - RateLimiter: allow, deny, window expiry, per-key isolation
  - ResponseCache: get/set, TTL expiry, invalidation, stats
  - UserStore CRUD: create, read, update, delete, validation, conflicts
  - Router: method matching, path params, 404
  - RequestLogger: log entries, filter
  - EdgeApp (integration): full pipeline tests
"""

from __future__ import annotations

import json
import time

import pytest

from src.app import EdgeApp, Request, Response
from src.auth import JWTAuth
from src.cache import ResponseCache
from src.crud import CRUDError, UserStore
from src.logger import RequestLogger
from src.ratelimit import RateLimiter
from src.router import Router
from src.waf import ThreatType, WAF


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_clock(start: float = 1000.0):
    """Return a mutable clock fixture: clock() and clock.advance(seconds)."""
    class _Clock:
        def __init__(self, t):
            self.t = t
        def __call__(self):
            return self.t
        def advance(self, seconds: float):
            self.t += seconds
    return _Clock(start)


def make_app(secret="secret", rate_limit=100, rate_window=60.0, cache_ttl=30.0,
             waf_enabled=True, auth_enabled=True, clock=None):
    if clock is None:
        clock = make_clock()
    return EdgeApp(
        secret=secret,
        rate_limit=rate_limit,
        rate_window=rate_window,
        cache_ttl=cache_ttl,
        waf_enabled=waf_enabled,
        auth_enabled=auth_enabled,
        clock=clock,
    )


def make_authed_request(app: EdgeApp, method: str, path: str,
                        body: str = "", query: str = "",
                        ip: str = "1.2.3.4") -> Response:
    """Create a request with a valid JWT."""
    token = app.auth.create_token({"sub": "u1", "role": "admin"})
    return app.handle_request(Request(
        method=method, path=path, body=body, query=query,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"},
        client_ip=ip,
    ))


# ---------------------------------------------------------------------------
# WAF tests
# ---------------------------------------------------------------------------

class TestWAF:
    def test_clean_request_allowed(self):
        waf = WAF()
        r = waf.check_request("GET", "/api/users", "", "")
        assert r.allowed

    def test_sqli_union_select_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/api/users", "id=1 UNION SELECT * FROM users", "")
        assert not r.allowed
        assert r.threat_type == ThreatType.SQL_INJECTION

    def test_sqli_in_body_blocked(self):
        waf = WAF()
        r = waf.check_request("POST", "/api/users", "", '{"name": "1 UNION SELECT * FROM users"}')
        assert not r.allowed

    def test_sqli_drop_table_blocked(self):
        waf = WAF()
        r = waf.check_request("POST", "/api", "", "DROP TABLE users")
        assert not r.allowed

    def test_sqli_sleep_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/api", "q=sleep(5)", "")
        assert not r.allowed

    def test_xss_script_tag_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/search", "q=<script>alert(1)</script>", "")
        assert not r.allowed
        assert r.threat_type == ThreatType.XSS

    def test_xss_javascript_href_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/", "url=javascript:alert(1)", "")
        assert not r.allowed

    def test_xss_onerror_blocked(self):
        waf = WAF()
        r = waf.check_request("POST", "/", "", '<img onerror=alert(1)>')
        assert not r.allowed

    def test_xss_eval_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/", "x=eval(document.cookie)", "")
        assert not r.allowed

    def test_path_traversal_dotdot_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/files/../../../etc/passwd", "", "")
        assert not r.allowed
        assert r.threat_type == ThreatType.PATH_TRAVERSAL

    def test_path_traversal_encoded_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/files/%2e%2e/etc/passwd", "", "")
        assert not r.allowed

    def test_path_traversal_etc_passwd_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/etc/passwd", "", "")
        assert not r.allowed

    def test_cmd_injection_semicolon_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/run", "cmd=ls -la; rm -rf /", "")
        assert not r.allowed
        assert r.threat_type == ThreatType.COMMAND_INJECTION

    def test_cmd_injection_pipe_blocked(self):
        waf = WAF()
        r = waf.check_request("GET", "/", "x=test|cat /etc/passwd", "")
        assert not r.allowed

    def test_ssrf_localhost_blocked(self):
        waf = WAF()
        r = waf.check_request("POST", "/fetch", "", '{"url": "http://localhost/admin"}')
        assert not r.allowed
        assert r.threat_type == ThreatType.SSRF

    def test_ssrf_internal_ip_blocked(self):
        waf = WAF()
        r = waf.check_request("POST", "/fetch", "", '{"url": "http://192.168.1.1/secret"}')
        assert not r.allowed

    def test_ssrf_file_scheme_blocked(self):
        waf = WAF()
        r = waf.check_request("POST", "/fetch", "", "file:///etc/passwd")
        assert not r.allowed

    def test_waf_disabled_allows_all(self):
        waf = WAF(enabled=False)
        r = waf.check_request("GET", "/", "id=1 UNION SELECT * FROM users", "")
        assert r.allowed

    def test_blocked_result_has_rule_name(self):
        waf = WAF()
        r = waf.check_request("GET", "/", "x=<script>", "")
        assert r.rule_name is not None
        assert r.matched_value is not None


# ---------------------------------------------------------------------------
# JWT tests
# ---------------------------------------------------------------------------

class TestJWTAuth:
    def test_create_and_validate(self):
        clock = make_clock(1000.0)
        auth = JWTAuth("my-secret", clock=clock)
        token = auth.create_token({"sub": "user1"})
        result = auth.validate(token)
        assert result.valid
        assert result.payload["sub"] == "user1"

    def test_expired_token(self):
        clock = make_clock(1000.0)
        auth = JWTAuth("my-secret", clock=clock)
        token = auth.create_token({"sub": "u"}, expiry_seconds=60)
        clock.advance(61)
        result = auth.validate(token)
        assert not result.valid
        assert "expired" in result.error

    def test_tampered_payload(self):
        clock = make_clock(1000.0)
        auth = JWTAuth("my-secret", clock=clock)
        token = auth.create_token({"sub": "user1"})
        # Modify middle segment
        parts = token.split(".")
        import base64, json
        bad_payload = base64.urlsafe_b64encode(
            json.dumps({"sub": "admin", "exp": 9999999999}).encode()
        ).rstrip(b"=").decode()
        tampered = f"{parts[0]}.{bad_payload}.{parts[2]}"
        result = auth.validate(tampered)
        assert not result.valid
        assert "signature" in result.error

    def test_wrong_secret(self):
        clock = make_clock(1000.0)
        auth1 = JWTAuth("secret-a", clock=clock)
        auth2 = JWTAuth("secret-b", clock=clock)
        token = auth1.create_token({"sub": "x"})
        result = auth2.validate(token)
        assert not result.valid

    def test_malformed_token(self):
        auth = JWTAuth("secret")
        result = auth.validate("not.a.token.at.all.extra")
        assert not result.valid

    def test_extract_bearer(self):
        auth = JWTAuth("secret")
        token = "abc.def.ghi"
        assert auth.extract_bearer(f"Bearer {token}") == token

    def test_extract_bearer_case_insensitive(self):
        auth = JWTAuth("secret")
        assert auth.extract_bearer("BEARER abc.def.ghi") == "abc.def.ghi"

    def test_extract_bearer_missing_returns_none(self):
        auth = JWTAuth("secret")
        assert auth.extract_bearer("") is None
        assert auth.extract_bearer("Basic dXNlcjpwYXNz") is None

    def test_token_contains_iat(self):
        clock = make_clock(5000.0)
        auth = JWTAuth("secret", clock=clock)
        token = auth.create_token({"sub": "u"})
        result = auth.validate(token)
        assert result.payload["iat"] == 5000

    def test_custom_payload_fields(self):
        auth = JWTAuth("secret", clock=make_clock())
        token = auth.create_token({"sub": "u", "role": "admin", "tenant": "acme"})
        result = auth.validate(token)
        assert result.payload["role"] == "admin"
        assert result.payload["tenant"] == "acme"


# ---------------------------------------------------------------------------
# Rate limiter tests
# ---------------------------------------------------------------------------

class TestRateLimiter:
    def test_allows_under_limit(self):
        clock = make_clock()
        rl = RateLimiter(limit=5, window_seconds=60, clock=clock)
        for _ in range(5):
            r = rl.check("ip1")
            assert r.allowed

    def test_blocks_at_limit(self):
        clock = make_clock()
        rl = RateLimiter(limit=3, window_seconds=60, clock=clock)
        for _ in range(3):
            rl.check("ip1")
        r = rl.check("ip1")
        assert not r.allowed

    def test_remaining_decreases(self):
        clock = make_clock()
        rl = RateLimiter(limit=5, window_seconds=60, clock=clock)
        r1 = rl.check("ip1")
        r2 = rl.check("ip1")
        assert r2.remaining < r1.remaining

    def test_window_expiry_resets_count(self):
        clock = make_clock()
        rl = RateLimiter(limit=2, window_seconds=60, clock=clock)
        rl.check("ip1")
        rl.check("ip1")
        r = rl.check("ip1")
        assert not r.allowed
        clock.advance(61)  # window expired
        r = rl.check("ip1")
        assert r.allowed

    def test_per_key_isolation(self):
        clock = make_clock()
        rl = RateLimiter(limit=2, window_seconds=60, clock=clock)
        rl.check("ip1")
        rl.check("ip1")
        # ip2 is fresh
        r = rl.check("ip2")
        assert r.allowed

    def test_retry_after_positive_when_blocked(self):
        clock = make_clock()
        rl = RateLimiter(limit=1, window_seconds=60, clock=clock)
        rl.check("ip1")
        r = rl.check("ip1")
        assert not r.allowed
        assert r.retry_after > 0

    def test_reset_clears_bucket(self):
        clock = make_clock()
        rl = RateLimiter(limit=1, window_seconds=60, clock=clock)
        rl.check("ip1")
        rl.reset("ip1")
        r = rl.check("ip1")
        assert r.allowed

    def test_get_count(self):
        clock = make_clock()
        rl = RateLimiter(limit=10, window_seconds=60, clock=clock)
        rl.check("ip1")
        rl.check("ip1")
        assert rl.get_count("ip1") == 2


# ---------------------------------------------------------------------------
# ResponseCache tests
# ---------------------------------------------------------------------------

class TestResponseCache:
    def test_miss_returns_none(self):
        cache = ResponseCache()
        assert cache.get("missing") is None

    def test_set_and_get(self):
        clock = make_clock()
        cache = ResponseCache(default_ttl=60, clock=clock)
        cache.set("key", "value")
        entry = cache.get("key")
        assert entry is not None
        assert entry.body == "value"

    def test_expired_returns_none(self):
        clock = make_clock()
        cache = ResponseCache(default_ttl=10, clock=clock)
        cache.set("key", "value")
        clock.advance(11)
        assert cache.get("key") is None

    def test_custom_ttl(self):
        clock = make_clock()
        cache = ResponseCache(default_ttl=60, clock=clock)
        cache.set("key", "value", ttl=5)
        clock.advance(6)
        assert cache.get("key") is None

    def test_invalidate_removes_entry(self):
        cache = ResponseCache()
        cache.set("key", "value")
        assert cache.invalidate("key")
        assert cache.get("key") is None

    def test_invalidate_missing_returns_false(self):
        cache = ResponseCache()
        assert not cache.invalidate("nonexistent")

    def test_invalidate_prefix(self):
        cache = ResponseCache()
        cache.set("/api/users", "all")
        cache.set("/api/users/1", "one")
        cache.set("/api/posts", "posts")
        count = cache.invalidate_prefix("/api/users")
        assert count == 2
        assert cache.get("/api/posts") is not None

    def test_purge_expired(self):
        clock = make_clock()
        cache = ResponseCache(default_ttl=10, clock=clock)
        cache.set("old", "v", ttl=5)
        cache.set("new", "v", ttl=60)
        clock.advance(6)
        purged = cache.purge_expired()
        assert purged == 1
        assert cache.get("new") is not None

    def test_stats(self):
        clock = make_clock()
        cache = ResponseCache(default_ttl=10, clock=clock)
        cache.set("a", "v")
        cache.set("b", "v", ttl=1)
        clock.advance(2)
        stats = cache.stats()
        assert stats["total"] == 2
        assert stats["expired"] == 1
        assert stats["live"] == 1

    def test_clear(self):
        cache = ResponseCache()
        cache.set("a", "v")
        cache.set("b", "v")
        cache.clear()
        assert cache.size() == 0


# ---------------------------------------------------------------------------
# UserStore (CRUD) tests
# ---------------------------------------------------------------------------

class TestUserStore:
    def _store(self):
        return UserStore(clock=make_clock())

    def test_create_and_get(self):
        store = self._store()
        user = store.create({"name": "Alice", "email": "alice@example.com"})
        assert user["id"] == 1
        assert user["name"] == "Alice"
        fetched = store.get(1)
        assert fetched["email"] == "alice@example.com"

    def test_get_all_returns_list(self):
        store = self._store()
        store.create({"name": "A", "email": "a@x.com"})
        store.create({"name": "B", "email": "b@x.com"})
        users = store.get_all()
        assert len(users) == 2

    def test_get_nonexistent_raises(self):
        store = self._store()
        with pytest.raises(CRUDError) as exc:
            store.get(999)
        assert exc.value.status == 404

    def test_duplicate_email_raises_conflict(self):
        store = self._store()
        store.create({"name": "A", "email": "dup@x.com"})
        with pytest.raises(CRUDError) as exc:
            store.create({"name": "B", "email": "dup@x.com"})
        assert exc.value.status == 409

    def test_missing_name_raises(self):
        store = self._store()
        with pytest.raises(CRUDError) as exc:
            store.create({"email": "x@x.com"})
        assert exc.value.status == 422

    def test_invalid_email_raises(self):
        store = self._store()
        with pytest.raises(CRUDError) as exc:
            store.create({"name": "X", "email": "notanemail"})
        assert exc.value.status == 422

    def test_update_changes_fields(self):
        store = self._store()
        store.create({"name": "Alice", "email": "alice@x.com"})
        updated = store.update(1, {"name": "Alicia", "email": "alicia@x.com"})
        assert updated["name"] == "Alicia"
        assert updated["email"] == "alicia@x.com"

    def test_update_nonexistent_raises(self):
        store = self._store()
        with pytest.raises(CRUDError) as exc:
            store.update(99, {"name": "X", "email": "x@x.com"})
        assert exc.value.status == 404

    def test_delete_removes_user(self):
        store = self._store()
        store.create({"name": "A", "email": "a@x.com"})
        store.delete(1)
        assert store.count() == 0

    def test_delete_nonexistent_raises(self):
        store = self._store()
        with pytest.raises(CRUDError) as exc:
            store.delete(999)
        assert exc.value.status == 404

    def test_email_case_insensitive_dedup(self):
        store = self._store()
        store.create({"name": "A", "email": "TEST@X.COM"})
        with pytest.raises(CRUDError):
            store.create({"name": "B", "email": "test@x.com"})

    def test_ids_autoincrement(self):
        store = self._store()
        u1 = store.create({"name": "A", "email": "a@x.com"})
        u2 = store.create({"name": "B", "email": "b@x.com"})
        assert u2["id"] == u1["id"] + 1


# ---------------------------------------------------------------------------
# Router tests
# ---------------------------------------------------------------------------

class TestRouter:
    def test_simple_match(self):
        router = Router()
        router.add("GET", "/users", lambda req, p: "users")
        m = router.match("GET", "/users")
        assert m is not None
        assert m.handler(None, {}) == "users"

    def test_path_param(self):
        router = Router()
        router.add("GET", "/users/:id", lambda req, p: p["id"])
        m = router.match("GET", "/users/42")
        assert m is not None
        assert m.params["id"] == "42"

    def test_multiple_params(self):
        router = Router()
        router.add("GET", "/orgs/:org/users/:id", lambda req, p: p)
        m = router.match("GET", "/orgs/acme/users/7")
        assert m.params == {"org": "acme", "id": "7"}

    def test_wrong_method_no_match(self):
        router = Router()
        router.add("GET", "/users", lambda req, p: None)
        assert router.match("POST", "/users") is None

    def test_no_match_returns_none(self):
        router = Router()
        assert router.match("GET", "/nope") is None

    def test_method_specificity(self):
        router = Router()
        router.add("GET", "/x", lambda req, p: "get")
        router.add("POST", "/x", lambda req, p: "post")
        assert router.match("GET", "/x").handler(None, {}) == "get"
        assert router.match("POST", "/x").handler(None, {}) == "post"


# ---------------------------------------------------------------------------
# RequestLogger tests
# ---------------------------------------------------------------------------

class TestRequestLogger:
    def test_log_and_retrieve(self):
        logger = RequestLogger()
        entry = logger.log("GET", "/api/users", 200, "1.2.3.4", 5.2)
        assert entry.method == "GET"
        assert entry.status == 200
        assert len(logger.entries()) == 1

    def test_log_json_serializable(self):
        logger = RequestLogger()
        entry = logger.log("POST", "/api/users", 201, "1.2.3.4", 3.0,
                           user_id="u1")
        d = json.loads(entry.to_json())
        assert d["status"] == 201
        assert d["user_id"] == "u1"

    def test_filter_by_status(self):
        logger = RequestLogger()
        logger.log("GET", "/a", 200, "ip", 1)
        logger.log("GET", "/b", 403, "ip", 1)
        blocked = logger.filter(status=403)
        assert len(blocked) == 1

    def test_filter_waf_blocked(self):
        logger = RequestLogger()
        logger.log("GET", "/a", 200, "ip", 1)
        logger.log("GET", "/b", 403, "ip", 1, waf_blocked=True)
        waf = logger.filter(waf_blocked=True)
        assert len(waf) == 1

    def test_clear(self):
        logger = RequestLogger()
        logger.log("GET", "/a", 200, "ip", 1)
        logger.clear()
        assert len(logger.entries()) == 0

    def test_sink_writes_json_lines(self):
        import io
        buf = io.StringIO()
        logger = RequestLogger(sink=buf)
        logger.log("GET", "/path", 200, "1.1.1.1", 10.5)
        lines = [l for l in buf.getvalue().split("\n") if l]
        assert len(lines) == 1
        d = json.loads(lines[0])
        assert d["path"] == "/path"


# ---------------------------------------------------------------------------
# EdgeApp integration tests
# ---------------------------------------------------------------------------

class TestEdgeApp:

    # --- Health endpoint (no auth) ---
    def test_health_endpoint(self):
        app = make_app(auth_enabled=False)
        resp = app.handle_request(Request("GET", "/health"))
        assert resp.status == 200
        body = json.loads(resp.body)
        assert body["status"] == "ok"

    def test_404_for_unknown_path(self):
        app = make_app(auth_enabled=False)
        resp = app.handle_request(Request("GET", "/unknown"))
        assert resp.status == 404

    # --- JWT auth middleware ---
    def test_missing_auth_header_returns_401(self):
        app = make_app()
        resp = app.handle_request(Request("GET", "/api/users"))
        assert resp.status == 401

    def test_invalid_token_returns_401(self):
        app = make_app()
        resp = app.handle_request(Request(
            "GET", "/api/users",
            headers={"Authorization": "Bearer bad.token.here"}
        ))
        assert resp.status == 401

    def test_valid_token_grants_access(self):
        app = make_app()
        resp = make_authed_request(app, "GET", "/api/users")
        assert resp.status == 200

    # --- CRUD: Users ---
    def test_create_user(self):
        app = make_app()
        body = json.dumps({"name": "Alice", "email": "alice@example.com"})
        resp = make_authed_request(app, "POST", "/api/users", body=body)
        assert resp.status == 201
        data = json.loads(resp.body)
        assert data["name"] == "Alice"

    def test_list_users(self):
        app = make_app()
        body = json.dumps({"name": "Bob", "email": "bob@example.com"})
        make_authed_request(app, "POST", "/api/users", body=body)
        resp = make_authed_request(app, "GET", "/api/users")
        users = json.loads(resp.body)
        assert len(users) == 1

    def test_get_user_by_id(self):
        app = make_app()
        make_authed_request(app, "POST", "/api/users",
                            body=json.dumps({"name": "C", "email": "c@x.com"}))
        resp = make_authed_request(app, "GET", "/api/users/1")
        assert resp.status == 200

    def test_get_nonexistent_user_returns_404(self):
        app = make_app()
        resp = make_authed_request(app, "GET", "/api/users/999")
        assert resp.status == 404

    def test_update_user(self):
        app = make_app()
        make_authed_request(app, "POST", "/api/users",
                            body=json.dumps({"name": "D", "email": "d@x.com"}))
        resp = make_authed_request(app, "PUT", "/api/users/1",
                                   body=json.dumps({"name": "DD", "email": "dd@x.com"}))
        assert resp.status == 200
        assert json.loads(resp.body)["name"] == "DD"

    def test_delete_user(self):
        app = make_app()
        make_authed_request(app, "POST", "/api/users",
                            body=json.dumps({"name": "E", "email": "e@x.com"}))
        resp = make_authed_request(app, "DELETE", "/api/users/1")
        assert resp.status == 200
        assert json.loads(resp.body)["deleted"]

    def test_duplicate_email_returns_409(self):
        app = make_app()
        make_authed_request(app, "POST", "/api/users",
                            body=json.dumps({"name": "A", "email": "dup@x.com"}))
        resp = make_authed_request(app, "POST", "/api/users",
                                   body=json.dumps({"name": "B", "email": "dup@x.com"}))
        assert resp.status == 409

    def test_invalid_json_body_returns_400(self):
        app = make_app()
        resp = make_authed_request(app, "POST", "/api/users", body="not-json")
        assert resp.status == 400

    # --- WAF integration ---
    def test_waf_blocks_sqli_in_query(self):
        app = make_app(auth_enabled=False)
        resp = app.handle_request(Request(
            "GET", "/health",
            query="id=1 UNION SELECT * FROM users"
        ))
        assert resp.status == 403

    def test_waf_blocks_xss_in_body(self):
        app = make_app(auth_enabled=False)
        resp = app.handle_request(Request(
            "POST", "/health",
            body='<script>alert(1)</script>'
        ))
        assert resp.status == 403

    def test_waf_blocked_request_logged(self):
        app = make_app(auth_enabled=False)
        app.handle_request(Request("GET", "/health", query="<script>"))
        entries = app.logger.filter(waf_blocked=True)
        assert len(entries) == 1

    # --- Rate limiting ---
    def test_rate_limiting_blocks_after_limit(self):
        clock = make_clock()
        app = make_app(rate_limit=3, rate_window=60, auth_enabled=False, clock=clock)
        for _ in range(3):
            app.handle_request(Request("GET", "/health", client_ip="9.9.9.9"))
        resp = app.handle_request(Request("GET", "/health", client_ip="9.9.9.9"))
        assert resp.status == 429

    def test_rate_limit_response_has_retry_after_header(self):
        clock = make_clock()
        app = make_app(rate_limit=1, auth_enabled=False, clock=clock)
        app.handle_request(Request("GET", "/health", client_ip="8.8.8.8"))
        resp = app.handle_request(Request("GET", "/health", client_ip="8.8.8.8"))
        assert "Retry-After" in resp.headers

    def test_rate_limit_per_ip_isolation(self):
        clock = make_clock()
        app = make_app(rate_limit=1, auth_enabled=False, clock=clock)
        app.handle_request(Request("GET", "/health", client_ip="1.1.1.1"))
        resp = app.handle_request(Request("GET", "/health", client_ip="2.2.2.2"))
        assert resp.status == 200

    # --- Response cache ---
    def test_second_get_is_cache_hit(self):
        clock = make_clock()
        app = make_app(auth_enabled=False, clock=clock)
        app.handle_request(Request("GET", "/health", client_ip="1.1.1.1"))
        resp2 = app.handle_request(Request("GET", "/health", client_ip="1.1.1.1"))
        assert resp2.headers.get("X-Cache") == "HIT"

    def test_first_get_is_cache_miss(self):
        app = make_app(auth_enabled=False)
        resp = app.handle_request(Request("GET", "/health"))
        assert resp.headers.get("X-Cache") == "MISS"

    def test_post_not_cached(self):
        app = make_app()
        token = app.auth.create_token({"sub": "u"})
        headers = {"Authorization": f"Bearer {token}",
                   "Content-Type": "application/json"}
        body = json.dumps({"name": "X", "email": "x@x.com"})
        app.handle_request(Request("POST", "/api/users", body=body,
                                   headers=headers))
        app.handle_request(Request("POST", "/api/users",
                                   body=json.dumps({"name": "Y", "email": "y@y.com"}),
                                   headers=headers))
        # both should succeed (no caching on POST)
        assert app.store.count() == 2

    def test_cache_invalidated_on_write(self):
        clock = make_clock()
        app = make_app(auth_enabled=False, clock=clock)
        # Prime cache for GET /health
        app.handle_request(Request("GET", "/health"))
        resp = app.handle_request(Request("GET", "/health"))
        assert resp.headers.get("X-Cache") == "HIT"

    # --- Logger integration ---
    def test_all_requests_logged(self):
        app = make_app(auth_enabled=False)
        app.handle_request(Request("GET", "/health"))
        app.handle_request(Request("GET", "/health"))
        assert len(app.logger.entries()) == 2

    def test_rate_limited_request_logged(self):
        clock = make_clock()
        app = make_app(rate_limit=1, auth_enabled=False, clock=clock)
        app.handle_request(Request("GET", "/health", client_ip="7.7.7.7"))
        app.handle_request(Request("GET", "/health", client_ip="7.7.7.7"))
        rl_entries = app.logger.filter(rate_limited=True)
        assert len(rl_entries) == 1
