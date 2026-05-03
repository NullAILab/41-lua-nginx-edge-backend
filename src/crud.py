"""
In-memory CRUD store for the /api/users resource.

Provides thread-safe create/read/update/delete operations.
Each user record: {id, name, email, role, created_at}.
"""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional


@dataclass
class User:
    id: int
    name: str
    email: str
    role: str = "user"
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at,
        }


class CRUDError(Exception):
    """Raised for domain-level errors (not found, conflict)."""
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class UserStore:
    """Thread-safe in-memory user store."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._users: Dict[int, User] = {}
        self._next_id = 1
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _email_exists(self, email: str, exclude_id: Optional[int] = None) -> bool:
        for u in self._users.values():
            if u.id == exclude_id:
                continue
            if u.email.lower() == email.lower():
                return True
        return False

    @staticmethod
    def _validate(data: dict) -> None:
        if not data.get("name", "").strip():
            raise CRUDError("name is required", 422)
        if not data.get("email", "").strip():
            raise CRUDError("email is required", 422)
        if "@" not in data["email"]:
            raise CRUDError("email is invalid", 422)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_all(self) -> List[dict]:
        with self._lock:
            return [u.to_dict() for u in sorted(self._users.values(),
                                                  key=lambda u: u.id)]

    def get(self, user_id: int) -> dict:
        with self._lock:
            user = self._users.get(user_id)
            if user is None:
                raise CRUDError(f"user {user_id} not found", 404)
            return user.to_dict()

    def create(self, data: dict) -> dict:
        self._validate(data)
        with self._lock:
            if self._email_exists(data["email"]):
                raise CRUDError("email already in use", 409)
            user = User(
                id=self._next_id,
                name=data["name"].strip(),
                email=data["email"].strip().lower(),
                role=data.get("role", "user"),
                created_at=self._clock(),
            )
            self._users[user.id] = user
            self._next_id += 1
            return user.to_dict()

    def update(self, user_id: int, data: dict) -> dict:
        with self._lock:
            user = self._users.get(user_id)
            if user is None:
                raise CRUDError(f"user {user_id} not found", 404)
            new_email = data.get("email", user.email).strip().lower()
            if new_email != user.email and self._email_exists(new_email, exclude_id=user_id):
                raise CRUDError("email already in use", 409)
            if not new_email or "@" not in new_email:
                raise CRUDError("email is invalid", 422)
            user.name = data.get("name", user.name).strip() or user.name
            user.email = new_email
            user.role = data.get("role", user.role)
            return user.to_dict()

    def delete(self, user_id: int) -> bool:
        with self._lock:
            if user_id not in self._users:
                raise CRUDError(f"user {user_id} not found", 404)
            del self._users[user_id]
            return True

    def count(self) -> int:
        with self._lock:
            return len(self._users)

    def clear(self) -> None:
        with self._lock:
            self._users.clear()
            self._next_id = 1
