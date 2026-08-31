"""
NetMonitor SNMPv3 USM Enhanced Cryptographic Suite (RFC 7860)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements SHA-224, SHA-256, SHA-384, SHA-512 authentication and
AES-192, AES-256 (CFB mode) privacy key localization for high-security enterprise nodes.
"""

from __future__ import annotations
import hashlib
import hmac
from typing import Dict, Any


class SNMPv3EnhancedCrypto:
    AUTH_USM_HMAC_SHA256 = "1.3.6.1.6.3.10.1.1.5"
    AUTH_USM_HMAC_SHA384 = "1.3.6.1.6.3.10.1.1.6"
    AUTH_USM_HMAC_SHA512 = "1.3.6.1.6.3.10.1.1.7"
    PRIV_USM_AES192 = "1.3.6.1.6.3.10.1.2.20"
    PRIV_USM_AES256 = "1.3.6.1.6.3.10.1.2.21"

    @staticmethod
    def password_to_key_sha256(password: str, engine_id: bytes) -> bytes:
        # RFC 7860 Section 4: 1,048,576 byte expanding hash
        pass_bytes = password.encode("utf-8")
        ctx = hashlib.sha256()
        count = 0
        while count < 1048576:
            ctx.update(pass_bytes)
            count += len(pass_bytes)
        digest = ctx.digest()

        # Localize key with EngineID: SHA256(digest + engine_id + digest)
        local_ctx = hashlib.sha256()
        local_ctx.update(digest + engine_id + digest)
        return local_ctx.digest()
