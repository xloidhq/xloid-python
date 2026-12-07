# xloid-sdk (Python)

Official Python SDK for **Login with Xloid** (OIDC + PKCE) and **Xloid Public APIs** (`apis.xloid.com`). Zero runtime dependencies, Python 3.10+.

## Installation

```bash
pip install xloid-sdk
```

## Login with Xloid (OIDC + PKCE)

```python
from xloid_sdk import XloidAuth, generate_pkce_pair

auth = XloidAuth(
    client_id="YOUR_CLIENT_ID",
    client_secret="YOUR_CLIENT_SECRET",
    redirect_uri="https://yourapp.com/auth/callback",
)

pkce = generate_pkce_pair()
authorize_url = auth.get_authorization_url(
    scopes=["openid", "profile", "email"],
    state="random-csrf-state",
    code_challenge=pkce.code_challenge,
)

# After redirect back to your callback:
tokens = auth.exchange_code(code="AUTH_CODE", code_verifier=pkce.code_verifier)
profile = auth.get_user_info(tokens["access_token"])
```

## Server-to-Server Public APIs

```python
from xloid_sdk import XloidClient

client = XloidClient(
    client_id="YOUR_CLIENT_ID",
    client_secret="YOUR_CLIENT_SECRET",
)

res = client.ping()
```

## Webhook Verification

```python
from xloid_sdk import verify_webhook_signature

is_valid = verify_webhook_signature(raw_body, request.headers["X-Xloid-Signature"], "YOUR_WEBHOOK_SECRET")
```
