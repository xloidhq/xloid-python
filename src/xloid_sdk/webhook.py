from __future__ import annotations

import hashlib
import hmac


def verify_webhook_signature(
    payload: bytes | str,
    signature_header: str,
    secret: str,
) -> bool:
    """Verify an Xloid HMAC-SHA256 webhook signature header (sha256=<hex>)."""
    if not signature_header or not secret:
        return False

    provided = signature_header.strip()
    if provided.startswith("sha256="):
        provided = provided[len("sha256=") :]
    if not provided:
        return False

    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided.lower())
