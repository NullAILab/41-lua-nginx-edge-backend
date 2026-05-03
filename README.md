# Project 41 — Edge Gateway

![Language](https://img.shields.io/badge/language-Python-blue)
![Tests](https://img.shields.io/badge/tests-96%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

In 2020, Cloudflare published research showing that its edge network blocked over 72 billion cyber threats per day — most of them stopped at the first layer, before a single packet reached an origin server. The insight is architectural: by processing security decisions *at the edge* (rate limiting, WAF filtering, authentication) rather than inside the application, you shrink the attack surface, reduce backend load, and enforce policies uniformly across every upstream service. This project reimplements that edge-security stack in pure Python — a full middleware pipeline (WAF → JWT auth → rate limiter → TTL cache → CRUD router) that mirrors the responsibilities of an OpenResty/Nginx+Lua gateway, making the concepts inspectable and testable without any infrastructure.

## Features

- **WAF engine** — detects and blocks SQLi (UNION/SELECT, sleep(), exec()), XSS (`<script>`, `onerror=`, `eval()`), path traversal (`../`, `etc/passwd`), command injection (`;rm`, `|cat`, backticks), and SSRF (localhost/RFC-1918 URLs, `file://`)
- **JWT authentication** — HS256 sign/verify using stdlib only (`hmac` + `base64`); injectable clock for expiry testing
- **Sliding-window rate limiter** — per-IP, thread-safe, configurable limit and window; returns `Retry-After` header on denial
- **TTL response cache** — GET-only, key-based, prefix invalidation, lazy expiry eviction, stats API
- **CRUD REST API** — `/api/users` with create/read/update/delete; in-memory store with email deduplication and input validation
- **Structured JSON logger** — every request logged with method, path, status, IP, latency, WAF/rate/cache flags
- **WSGI adapter** — drop-in WSGI entry point for any Python WSGI server

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.10+ (stdlib only) |
| WAF | Custom regex rule engine |
| Auth | HMAC-SHA256 JWT (no external lib) |
| Rate limiting | Sliding window (deque + threading.Lock) |
| Cache | In-memory TTL dict |
| Tests | pytest 8 |

## Project Structure

```
41-lua-nginx-edge-backend/
├── src/
│   ├── __init__.py
│   ├── waf.py         # WAF rule engine (SQLi, XSS, traversal, cmdinj, SSRF)
│   ├── auth.py        # JWT HS256 create/validate
│   ├── ratelimit.py   # Sliding-window per-IP rate limiter
│   ├── cache.py       # TTL response cache
│   ├── crud.py        # UserStore CRUD with validation
│   ├── router.py      # URL router with :param support
│   ├── logger.py      # Structured JSON request logger
│   └── app.py         # EdgeApp middleware pipeline + WSGI adapter
├── tests/
│   └── test_edge_backend.py   # 96 tests
├── requirements.txt
├── pytest.ini
└── LICENSE
```

## Usage

```python
from src.app import EdgeApp, Request

app = EdgeApp(secret="my-jwt-secret", rate_limit=100, cache_ttl=30)

# Create a token
token = app.auth.create_token({"sub": "user1", "role": "admin"})

# Make a request
resp = app.handle_request(Request(
    method="POST",
    path="/api/users",
    body='{"name": "Alice", "email": "alice@example.com"}',
    headers={"Authorization": f"Bearer {token}",
             "Content-Type": "application/json"},
    client_ip="203.0.113.1",
))
print(resp.status, resp.body)
```

### Middleware order

```
Request
  │
  ├─ WAF check         → 403 if SQLi/XSS/traversal/cmdinj/SSRF
  ├─ JWT verify        → 401 if missing or invalid (on /api/* routes)
  ├─ Rate limit        → 429 + Retry-After if over limit
  ├─ Cache lookup      → 200 X-Cache:HIT if GET hit
  ├─ Router dispatch   → 404 if no match
  └─ CRUD handler      → 200/201/404/409/422
```

## Running Tests

```bash
pip install -r requirements.txt
pytest
```

## References

- [Cloudflare WAF Rule Categories](https://developers.cloudflare.com/waf/managed-rules/)
- [OWASP ModSecurity Core Rule Set](https://coreruleset.org/)
- [RFC 7519 — JSON Web Tokens](https://datatracker.ietf.org/doc/html/rfc7519)
- [OpenResty — Nginx + LuaJIT](https://openresty.org/en/getting-started.html)
- [OWASP Top 10 — A03: Injection](https://owasp.org/Top10/A03_2021-Injection/)

## License

MIT License — Responsible Use Guidelines apply. See [LICENSE](LICENSE) for full terms.
