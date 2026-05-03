"""
WAF (Web Application Firewall) rule engine.

Detects and blocks:
  - SQL injection
  - Cross-site scripting (XSS)
  - Path traversal
  - Command injection
  - SSRF / internal IP probing
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional


class ThreatType(str, Enum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_INJECTION = "command_injection"
    SSRF = "ssrf"


@dataclass
class WafResult:
    allowed: bool
    threat_type: Optional[ThreatType] = None
    rule_name: Optional[str] = None
    matched_value: Optional[str] = None

    @classmethod
    def allow(cls) -> "WafResult":
        return cls(allowed=True)

    @classmethod
    def block(cls, threat_type: ThreatType, rule_name: str,
               matched_value: str = "") -> "WafResult":
        return cls(
            allowed=False,
            threat_type=threat_type,
            rule_name=rule_name,
            matched_value=matched_value[:100],
        )


# ---------------------------------------------------------------------------
# Rule patterns
# ---------------------------------------------------------------------------

_SQL_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"(\bunion\b.+\bselect\b)",
        r"(\bselect\b.+\bfrom\b)",
        r"(\binsert\b.+\binto\b)",
        r"(\bdelete\b.+\bfrom\b)",
        r"(\bdrop\b.+\btable\b)",
        r'(\bor\b\s+["\047]\d+["\047]\s*=\s*["\047]\d+["\047])',
        r"(--\s*$)",
        r"(;\s*(drop|alter|truncate|delete|update)\b)",
        r"(\bsleep\s*\(\d+\))",
        r"(\bwaitfor\s+delay\b)",
        r"(/\*.*\*/)",
        r"(\bxp_cmdshell\b)",
        r"(\bexec\s*\()",
        r"(\b0x[0-9a-f]{4,}\b)",
    ]
]

_XSS_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"<script[^>]*>",
        r"javascript\s*:",
        r"vbscript\s*:",
        r"on\w+\s*=",                    # onerror=, onclick=, etc.
        r"<\s*iframe",
        r"<\s*object",
        r"<\s*embed",
        r"<\s*svg[^>]*on\w+",
        r"expression\s*\(",
        r"document\s*\.\s*cookie",
        r"document\s*\.\s*write\s*\(",
        r"window\s*\.\s*location",
        r"eval\s*\(",
        r"alert\s*\(",
        r"&#x?[0-9a-f]+;",              # HTML entity encoding XSS
    ]
]

_PATH_TRAVERSAL_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e[%/\\]",
        r"etc/passwd",
        r"etc/shadow",
        r"win(dows)?/system32",
        r"\.\.%2f",
        r"\.\.%5c",
    ]
]

_CMD_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r";\s*(ls|cat|rm|wget|curl|bash|sh|python|perl|ruby)\b",
        r"\|\s*(ls|cat|rm|wget|curl|bash|sh)\b",
        r"`[^`]{1,100}`",              # backtick execution
        r"\$\([^)]{1,100}\)",          # $(command)
        r"\b(nc|ncat|netcat)\s+-[a-z]",
        r"\b(wget|curl)\s+https?://",
    ]
]

_SSRF_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"https?://(?:127\.\d+\.\d+\.\d+|localhost)",
        r"https?://(?:10\.\d+\.\d+\.\d+)",
        r"https?://(?:192\.168\.\d+\.\d+)",
        r"https?://(?:172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)",
        r"https?://(?:169\.254\.\d+\.\d+)",  # link-local
        r"file://",
        r"gopher://",
        r"ftp://",
        r"dict://",
    ]
]


class WAF:
    """
    Stateless WAF that inspects HTTP request fields for known attack patterns.
    """

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _decode(value: str) -> str:
        """URL-decode once to catch encoded payloads."""
        try:
            return urllib.parse.unquote(value)
        except Exception:
            return value

    def _check_patterns(
        self,
        value: str,
        patterns: List[re.Pattern],
        threat: ThreatType,
        rule_prefix: str,
    ) -> Optional[WafResult]:
        decoded = self._decode(value)
        for pat in patterns:
            m = pat.search(decoded)
            if m:
                return WafResult.block(threat, f"{rule_prefix}:{pat.pattern[:40]}",
                                       m.group(0))
        return None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check_request(
        self,
        method: str,
        path: str,
        query: str = "",
        body: str = "",
        headers: Optional[Dict[str, str]] = None,
    ) -> WafResult:
        """
        Inspect an HTTP request for WAF violations.

        Returns WafResult(allowed=True) if clean, or WafResult(allowed=False)
        with threat details if a rule fires.
        """
        if not self.enabled:
            return WafResult.allow()

        targets = [path, query, body]
        if headers:
            # Check User-Agent and Referer; skip auth headers
            for key in ("user-agent", "referer", "x-forwarded-for"):
                val = headers.get(key, headers.get(key.title(), ""))
                if val:
                    targets.append(val)

        combined = " ".join(targets)

        checks = [
            (combined, _SQL_PATTERNS, ThreatType.SQL_INJECTION, "sqli"),
            (combined, _XSS_PATTERNS, ThreatType.XSS, "xss"),
            (path + query, _PATH_TRAVERSAL_PATTERNS, ThreatType.PATH_TRAVERSAL, "traversal"),
            (combined, _CMD_INJECTION_PATTERNS, ThreatType.COMMAND_INJECTION, "cmdinj"),
            (combined, _SSRF_PATTERNS, ThreatType.SSRF, "ssrf"),
        ]

        for value, patterns, threat, prefix in checks:
            result = self._check_patterns(value, patterns, threat, prefix)
            if result is not None:
                return result

        return WafResult.allow()
