import hashlib
import hmac
import json
import unittest
import urllib.parse

from xloid_sdk import (
    XloidApiError,
    XloidAuth,
    XloidClient,
    generate_pkce_pair,
    verify_webhook_signature,
)


class XloidSdkTests(unittest.TestCase):
    def test_pkce_and_authorization_url(self) -> None:
        pair = generate_pkce_pair()
        self.assertGreaterEqual(len(pair.code_verifier), 43)
        self.assertEqual(pair.code_challenge_method, "S256")

        auth = XloidAuth(
            client_id="app_123",
            redirect_uri="https://partner.example/callback",
        )
        url = auth.get_authorization_url(
            scopes=["openid", "profile", "email"],
            state="st_xyz",
            code_challenge=pair.code_challenge,
        )
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)

        self.assertEqual(parsed.netloc, "accounts.xloid.com")
        self.assertEqual(parsed.path, "/oauth/authorize")
        self.assertEqual(query["client_id"], ["app_123"])
        self.assertEqual(query["code_challenge"], [pair.code_challenge])
        self.assertEqual(query["code_challenge_method"], ["S256"])

    def test_auth_exchange_code_and_userinfo(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_transport(method, url, headers, body, timeout):
            calls.append((method, url))
            if url.endswith("/v1/oauth/token"):
                return 200, json.dumps(
                    {
                        "access_token": "tok_user",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }
                ).encode("utf-8")
            if url.endswith("/v1/oauth/userinfo"):
                self.assertEqual(headers.get("Authorization"), "Bearer tok_user")
                return 200, json.dumps(
                    {"sub": "usr_1", "email": "dev@example.com"}
                ).encode("utf-8")
            return 404, b"{}"

        auth = XloidAuth(
            client_id="app_123",
            client_secret="sec_456",
            redirect_uri="https://partner.example/callback",
            transport=fake_transport,
        )
        tokens = auth.exchange_code("code_abc", code_verifier="ver_123")
        self.assertEqual(tokens["access_token"], "tok_user")

        user = auth.get_user_info(tokens["access_token"])
        self.assertEqual(user["sub"], "usr_1")
        self.assertEqual(len(calls), 2)

    def test_client_caches_access_token_and_raises_api_error(self) -> None:
        token_requests = 0

        def fake_transport(method, url, headers, body, timeout):
            nonlocal token_requests
            if url.endswith("/v1/oauth/token"):
                token_requests += 1
                return 200, json.dumps(
                    {"access_token": "s2s_tok", "expires_in": 3600}
                ).encode("utf-8")
            if url.endswith("/v1/sample/ping"):
                return 200, json.dumps({"ok": True, "data": {"pong": True}}).encode("utf-8")
            return 403, json.dumps(
                {"error": {"code": "ENDPOINT_NOT_APPROVED", "message": "Endpoint not allowed"}}
            ).encode("utf-8")

        client = XloidClient(
            client_id="app_123",
            client_secret="sec_456",
            transport=fake_transport,
        )
        first = client.ping()
        second = client.ping()
        self.assertTrue(first["ok"])
        self.assertTrue(second["ok"])
        self.assertEqual(token_requests, 1)

        with self.assertRaises(XloidApiError) as ctx:
            client.request("GET", "/v1/restricted")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "ENDPOINT_NOT_APPROVED")

    def test_verify_webhook_signature(self) -> None:
        payload = '{"event":"payment.settled"}'
        secret = "whsec_test"
        digest = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()

        self.assertTrue(verify_webhook_signature(payload, f"sha256={digest}", secret))
        self.assertFalse(verify_webhook_signature(payload, "sha256=deadbeef", secret))


if __name__ == "__main__":
    unittest.main()
