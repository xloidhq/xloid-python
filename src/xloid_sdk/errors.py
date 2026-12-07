from __future__ import annotations

from typing import Any


class XloidApiError(Exception):
    """Error raised when an Xloid API or OAuth endpoint returns a non-2xx response."""

    def __init__(
        self,
        message: str,
        *,
        status: int,
        code: str | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details
