"""
NetMonitor Authentication, JWT & RBAC Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Provides JSON Web Token (JWT) issuance, HMAC-SHA256 signature verification,
role-based access control (RBAC), and API Key validation.
"""

from __future__ import annotations
import hmac
import hashlib
import base64
import json
import time
from typing import Dict, Any, Optional, Tuple


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(data_str: str) -> bytes:
    padding = 4 - (len(data_str) % 4)
    if padding < 4:
        data_str += "=" * padding
    return base64.urlsafe_b64decode(data_str.encode("ascii"))


class AuthManager:
    def __init__(self, secret_key: str = "netmonitor-super-secret-key-change-me", expiry_seconds: int = 86400):
        self.secret_key = secret_key.encode("utf-8")
        self.expiry_seconds = expiry_seconds

    def hash_password(self, password: str, salt: Optional[str] = None) -> str:
        if salt is None:
            salt = base64.b64encode(hashlib.sha256(str(time.time()).encode()).digest()[:8]).decode("ascii")
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
        return f"{salt}${base64.b64encode(derived).decode('ascii')}"

    def verify_password(self, password: str, stored_hash: str) -> bool:
        if "$" not in stored_hash:
            return False
        salt, _ = stored_hash.split("$", 1)
        return self.hash_password(password, salt=salt) == stored_hash

    def create_jwt(self, user_id: str, username: str, role: str = "operator") -> str:
        header = {"alg": "HS256", "typ": "JWT"}
        now = int(time.time())
        payload = {
            "sub": user_id,
            "username": username,
            "role": role,
            "iat": now,
            "exp": now + self.expiry_seconds,
        }

        h_enc = base64url_encode(json.dumps(header).encode("utf-8"))
        p_enc = base64url_encode(json.dumps(payload).encode("utf-8"))
        sig_input = f"{h_enc}.{p_enc}".encode("utf-8")
        signature = hmac.new(self.secret_key, sig_input, hashlib.sha256).digest()
        sig_enc = base64url_encode(signature)

        return f"{h_enc}.{p_enc}.{sig_enc}"

    def verify_jwt(self, token_str: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        """Returns (is_valid, payload, error_message)."""
        parts = token_str.split(".")
        if len(parts) != 3:
            return False, None, "Malformed JWT structure"

        h_enc, p_enc, sig_enc = parts
        sig_input = f"{h_enc}.{p_enc}".encode("utf-8")
        expected_sig = hmac.new(self.secret_key, sig_input, hashlib.sha256).digest()

        try:
            provided_sig = base64url_decode(sig_enc)
        except Exception:
            return False, None, "Invalid base64 signature"

        if not hmac.compare_digest(expected_sig, provided_sig):
            return False, None, "Invalid signature"

        try:
            payload = json.loads(base64url_decode(p_enc).decode("utf-8"))
        except Exception:
            return False, None, "Invalid payload JSON"

        now = int(time.time())
        if payload.get("exp", 0) < now:
            return False, None, "Token expired"

        return True, payload, None
