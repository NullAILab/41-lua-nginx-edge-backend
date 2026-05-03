"""
URL router — maps (method, path) to handler functions.

Supports path parameters: /api/users/:id
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class RouteMatch:
    handler: Callable
    params: Dict[str, str]


class Router:
    """
    Simple regex-based router.

    Pattern syntax: use :name for path parameters, e.g. /api/users/:id
    """

    def __init__(self):
        self._routes: List[Tuple[str, re.Pattern, List[str], Callable]] = []

    def _compile(self, pattern: str) -> Tuple[re.Pattern, List[str]]:
        """Convert :param placeholders to named regex groups."""
        param_names = []
        regex = re.sub(
            r":([a-zA-Z_][a-zA-Z0-9_]*)",
            lambda m: (param_names.append(m.group(1)), f"(?P<{m.group(1)}>[^/]+)")[1],
            re.escape(pattern).replace(r"\:([a-zA-Z_]", ":([a-zA-Z_]"),
        )
        # redo — simpler approach
        param_names.clear()
        parts = re.split(r"(:[a-zA-Z_][a-zA-Z0-9_]*)", pattern)
        regex_parts = []
        for part in parts:
            if part.startswith(":"):
                name = part[1:]
                param_names.append(name)
                regex_parts.append(f"(?P<{name}>[^/]+)")
            else:
                regex_parts.append(re.escape(part))
        return re.compile("^" + "".join(regex_parts) + "$"), param_names

    def add(self, method: str, pattern: str, handler: Callable) -> None:
        compiled, params = self._compile(pattern)
        self._routes.append((method.upper(), compiled, params, handler))

    def match(self, method: str, path: str) -> Optional[RouteMatch]:
        for route_method, regex, param_names, handler in self._routes:
            if route_method != method.upper():
                continue
            m = regex.match(path)
            if m:
                params = {name: m.group(name) for name in param_names}
                return RouteMatch(handler=handler, params=params)
        return None

    # Convenience decorators
    def get(self, pattern: str):
        return lambda fn: self.add("GET", pattern, fn) or fn

    def post(self, pattern: str):
        return lambda fn: self.add("POST", pattern, fn) or fn

    def put(self, pattern: str):
        return lambda fn: self.add("PUT", pattern, fn) or fn

    def delete(self, pattern: str):
        return lambda fn: self.add("DELETE", pattern, fn) or fn
