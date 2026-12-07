from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class PkcePair:
    code_verifier: str
    code_challenge: str
    code_challenge_method: str = "S256"


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_pkce_pair(byte_length: int = 32) -> PkcePair:
    """Generate a high-entropy PKCE verifier and S256 challenge."""
    verifier = _base64url(secrets.token_bytes(byte_length))
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = _base64url(digest)
    return PkcePair(code_verifier=verifier, code_challenge=challenge)
