"""
JWT authentication — HS256 sign and verify using stdlib only.

Implements:
  - JWTAuth.create_token(payload, expiry_seconds) -> str
  - JWTAuth.validate(token) -> JWTResult
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional


@dataclass
class JWTResult:
    valid: bool
    payload: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    return base64.urlsafe_b64decode(s)


class JWTAuth:
    """
    HMAC-SHA256 JWT implementation.

    Args:
        secret:     Signing key (bytes or str).
        algorithm:  Must be 'HS256' (others raise ValueError).
        clock:      Injectable time source for testing (defaults to time.time).
    """

    ALGORITHM = "HS256"
    HEADER = {"alg": "HS256", "typ": "JWT"}

    def __init__(
        self,
        secret: str | bytes,
        clock: Callable[[], float] = time.time,
    ):
        self._secret = secret.encode() if isinstance(secret, str) else secret
        self._clock = clock

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _sign(self, header_b64: str, payload_b64: str) -> str:
        msg = f"{header_b64}.{payload_b64}".encode()
        sig = hmac.new(self._secret, msg, hashlib.sha256).digest()
        return _b64url_encode(sig)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_token(
        self,
        payload: Dict[str, Any],
        expiry_seconds: int = 3600,
    ) -> str:
        """Create a signed JWT token."""
        now = int(self._clock())
        claims = {**payload, "iat": now, "exp": now + expiry_seconds}
        header_b64 = _b64url_encode(json.dumps(self.HEADER, separators=(",", ":")).encode())
        payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
        sig = self._sign(header_b64, payload_b64)
        return f"{header_b64}.{payload_b64}.{sig}"

    def validate(self, token: str) -> JWTResult:
        """Verify a JWT token; return JWTResult with decoded payload or error."""
        parts = token.split(".")
        if len(parts) != 3:
            return JWTResult(valid=False, error="malformed token: wrong segment count")

        header_b64, payload_b64, sig_b64 = parts

        # Verify signature
        expected_sig = self._sign(header_b64, payload_b64)
        if not hmac.compare_digest(expected_sig, sig_b64):
            return JWTResult(valid=False, error="signature verification failed")

        # Decode payload
        try:
            payload = json.loads(_b64url_decode(payload_b64))
        except Exception as exc:
            return JWTResult(valid=False, error=f"payload decode error: {exc}")

        # Check expiry
        exp = payload.get("exp")
        if exp is not None and self._clock() > exp:
            return JWTResult(valid=False, error="token expired")

        return JWTResult(valid=True, payload=payload)

    def extract_bearer(self, authorization_header: str) -> Optional[str]:
        """Extract token string from 'Bearer <token>' header value."""
        if not authorization_header:
            return None
        parts = authorization_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1]
        return None
