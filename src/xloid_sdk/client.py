from __future__ import annotations

import json
import time
from typing import Any

from .auth import DEFAULT_API_BASE_URL, TransportFn, _parse_json_response, default_transport


class XloidClient:
    """Server-to-server client for Xloid Public APIs using client_credentials."""

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        api_base_url: str = DEFAULT_API_BASE_URL,
        timeout: float = 15.0,
        transport: TransportFn | None = None,
        clock: Any = None,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.api_base_url = api_base_url.rstrip("/")
        self.timeout = timeout
        self._transport = transport or default_transport
        self._clock = clock or time.time
        self._cached_token: str | None = None
        self._token_expires_at: float = 0.0

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        now = float(self._clock())
        if not force_refresh and self._cached_token and now < self._token_expires_at - 30.0:
            return self._cached_token

        body = json.dumps(
            {
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            }
        ).encode("utf-8")
        status, raw = self._transport(
            "POST",
            f"{self.api_base_url}/v1/oauth/token",
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            body,
            self.timeout,
        )
        data = _parse_json_response(status, raw)
        token = data["access_token"]
        expires_in = float(data.get("expires_in", 3600))
        self._cached_token = token
        self._token_expires_at = now + expires_in
        return token

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        token = self.get_access_token()
        normalized_path = path if path.startswith("/") else f"/{path}"
        req_headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        }
        if headers:
            req_headers.update(headers)

        body: bytes | None = None
        if json_body is not None:
            req_headers["Content-Type"] = "application/json"
            body = json.dumps(json_body).encode("utf-8")

        status, raw = self._transport(
            method.upper(),
            f"{self.api_base_url}{normalized_path}",
            req_headers,
            body,
            self.timeout,
        )
        return _parse_json_response(status, raw)

    def ping(self) -> Any:
        return self.request("GET", "/v1/sample/ping")

    def get_sample_status(self) -> Any:
        return self.request("GET", "/v1/sample/status")
