from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from .errors import XloidApiError

DEFAULT_ACCOUNTS_BASE_URL = "https://accounts.xloid.com"
DEFAULT_API_BASE_URL = "https://apis.xloid.com"

TransportFn = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, bytes]]


def default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _parse_json_response(status: int, raw: bytes) -> Any:
    if not raw:
        data: Any = None
    else:
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            data = raw.decode("utf-8", errors="replace")

    if status < 200 or status >= 300:
        if isinstance(data, dict):
            err_obj = data.get("error")
            if isinstance(err_obj, dict):
                message = err_obj.get("message") or f"HTTP {status}"
                code = err_obj.get("code")
                details = err_obj.get("details")
            else:
                message = (
                    data.get("error_description")
                    or (err_obj if isinstance(err_obj, str) else None)
                    or f"HTTP {status}"
                )
                code = err_obj if isinstance(err_obj, str) else None
                details = data
        else:
            message = f"HTTP {status}"
            code = None
            details = data
        raise XloidApiError(str(message), status=status, code=code, details=details)

    return data


class XloidAuth:
    """Login with Xloid (OIDC + PKCE) client."""

    def __init__(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        client_secret: str | None = None,
        accounts_base_url: str = DEFAULT_ACCOUNTS_BASE_URL,
        api_base_url: str = DEFAULT_API_BASE_URL,
        timeout: float = 15.0,
        transport: TransportFn | None = None,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.accounts_base_url = accounts_base_url.rstrip("/")
        self.api_base_url = api_base_url.rstrip("/")
        self.timeout = timeout
        self._transport = transport or default_transport

    def get_authorization_url(
        self,
        *,
        scopes: list[str] | None = None,
        state: str | None = None,
        nonce: str | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str = "S256",
    ) -> str:
        params: dict[str, str] = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(scopes or ["openid", "profile", "email"]),
        }
        if state:
            params["state"] = state
        if nonce:
            params["nonce"] = nonce
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = code_challenge_method
        return f"{self.accounts_base_url}/oauth/authorize?{urllib.parse.urlencode(params)}"

    def exchange_code(self, code: str, *, code_verifier: str | None = None) -> dict[str, Any]:
        payload: dict[str, str] = {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "code": code,
        }
        if self.client_secret:
            payload["client_secret"] = self.client_secret
        if code_verifier:
            payload["code_verifier"] = code_verifier
        return self._post_json(f"{self.api_base_url}/v1/oauth/token", payload)

    def refresh_token(self, refresh_token: str) -> dict[str, Any]:
        payload: dict[str, str] = {
            "grant_type": "refresh_token",
            "client_id": self.client_id,
            "refresh_token": refresh_token,
        }
        if self.client_secret:
            payload["client_secret"] = self.client_secret
        return self._post_json(f"{self.api_base_url}/v1/oauth/token", payload)

    def get_user_info(self, access_token: str) -> dict[str, Any]:
        status, raw = self._transport(
            "GET",
            f"{self.api_base_url}/v1/oauth/userinfo",
            {
                "Accept": "application/json",
                "Authorization": f"Bearer {access_token}",
            },
            None,
            self.timeout,
        )
        return _parse_json_response(status, raw)

    def revoke_token(self, token: str, *, token_type_hint: str | None = None) -> None:
        payload: dict[str, str] = {
            "token": token,
            "client_id": self.client_id,
        }
        if self.client_secret:
            payload["client_secret"] = self.client_secret
        if token_type_hint:
            payload["token_type_hint"] = token_type_hint
        self._post_json(f"{self.api_base_url}/v1/oauth/revoke", payload)

    def _post_json(self, url: str, payload: dict[str, Any]) -> Any:
        body = json.dumps(payload).encode("utf-8")
        status, raw = self._transport(
            "POST",
            url,
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            body,
            self.timeout,
        )
        return _parse_json_response(status, raw)
