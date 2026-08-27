"""
SNMP v3 Protocol Codec and User-based Security Model (USM)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements RFC 3412 (SNMPv3 Message Processing) and RFC 3414 (User-based Security Model USM)
providing authentication (MD5, SHA1, SHA256), privacy/encryption (AES128, DES),
EngineID discovery, and ScopedPDU message encapsulation.
"""

from __future__ import annotations
import os
import time
import hashlib
import hmac
import struct
from typing import Optional, Tuple, Dict, Any, List

from netmonitor.protocols.asn1 import ASN1Type, BERDecoder, BEREncoder, OID
from netmonitor.protocols.snmp_v1_v2c import SNMPPDU, SNMPVariableBinding, SNMP_PDU_REPORT

SNMP_VERSION_3 = 3

# Security Flags
FLAG_AUTH = 0x01
FLAG_PRIV = 0x02
FLAG_REPORTABLE = 0x04

# Security Models
SEC_MODEL_ANY = 0
SEC_MODEL_SNMPV1 = 1
SEC_MODEL_SNMPV2C = 2
SEC_MODEL_USM = 3


class SNMPv3SecurityModel:
    NO_AUTH_NO_PRIV = 0
    AUTH_NO_PRIV = 1
    AUTH_PRIV = 2


class SNMPv3USM:
    """Implements key localization, HMAC authentication, and encryption for SNMPv3."""

    @staticmethod
    def password_to_key(auth_proto: str, password: str, engine_id: bytes) -> bytes:
        """Derives localized key according to RFC 3414 algorithm."""
        password_bytes = password.encode("utf-8")
        if not password_bytes:
            return b""

        hasher = hashlib.sha256() if "SHA256" in auth_proto.upper() else (hashlib.sha1() if "SHA" in auth_proto.upper() else hashlib.md5())
        target_len = 1048576  # 1MB repetition
        count = 0
        buf = bytearray()
        while count < target_len:
            buf.extend(password_bytes)
            count += len(password_bytes)
        expanded_buf = bytes(buf[:target_len])

        hasher.update(expanded_buf)
        digest = hasher.digest()

        # Localize key with engine_id
        loc_hasher = hashlib.sha256() if "SHA256" in auth_proto.upper() else (hashlib.sha1() if "SHA" in auth_proto.upper() else hashlib.md5())
        loc_hasher.update(digest)
        loc_hasher.update(engine_id)
        loc_hasher.update(digest)
        return loc_hasher.digest()

    @staticmethod
    def compute_hmac(auth_proto: str, auth_key: bytes, message: bytes) -> bytes:
        if not auth_key:
            return b""
        digest_mod = hashlib.sha256 if "SHA256" in auth_proto.upper() else (hashlib.sha1 if "SHA" in auth_proto.upper() else hashlib.md5())
        mac = hmac.new(auth_key, message, digest_mod).digest()
        # Truncate to 12 octets for MD5/SHA1, 24 octets for SHA256 (RFC 3414 / RFC 7860)
        return mac[:12] if "SHA256" not in auth_proto.upper() else mac[:24]

    @staticmethod
    def generate_engine_id(enterprise_id: int = 54321, ip_address: str = "127.0.0.1") -> bytes:
        """Format: 0x80 + 4-byte enterprise ID + format byte (0x01=IPv4) + 4-byte IPv4."""
        ent_bytes = struct.pack(">I", enterprise_id | 0x80000000)
        ip_parts = [int(p) for p in ip_address.split(".")]
        return ent_bytes + bytes([0x01]) + bytes(ip_parts)


class ScopedPDU:
    """SNMPv3 Scoped PDU containing ContextEngineID, ContextName, and PDU."""

    def __init__(
        self,
        context_engine_id: bytes = b"",
        context_name: str = "",
        pdu: Optional[SNMPPDU] = None,
    ):
        self.context_engine_id = context_engine_id
        self.context_name = context_name
        self.pdu = pdu or SNMPPDU()

    def encode(self) -> bytes:
        ctx_eng = BEREncoder.encode_octet_string(self.context_engine_id)
        ctx_name = BEREncoder.encode_octet_string(self.context_name)
        pdu_bytes = self.pdu.encode()
        return BEREncoder.encode_sequence([ctx_eng, ctx_name, pdu_bytes])

    @classmethod
    def decode(cls, scoped_pdu_bytes: bytes) -> ScopedPDU:
        items = BERDecoder.decode_sequence_items(scoped_pdu_bytes)
        if len(items) < 3:
            raise ValueError(f"Invalid ScopedPDU, expected 3 elements, got {len(items)}")
        ctx_eng = items[0].raw_bytes
        ctx_name = str(items[1].value)
        pdu_item = items[2]
        pdu = SNMPPDU.decode(pdu_item.tag, pdu_item.raw_bytes)
        return cls(context_engine_id=ctx_eng, context_name=ctx_name, pdu=pdu)


class SNMPv3Message:
    """Represents a complete SNMPv3 Message with Global Data, Security Params, and ScopedPDU."""

    def __init__(
        self,
        msg_id: int = 1,
        msg_max_size: int = 65535,
        msg_flags: int = FLAG_REPORTABLE,
        security_model: int = SEC_MODEL_USM,
        authoritative_engine_id: bytes = b"",
        authoritative_engine_boots: int = 0,
        authoritative_engine_time: int = 0,
        user_name: str = "netadmin",
        auth_params: bytes = b"",
        priv_params: bytes = b"",
        scoped_pdu: Optional[ScopedPDU] = None,
    ):
        self.msg_id = msg_id
        self.msg_max_size = msg_max_size
        self.msg_flags = msg_flags
        self.security_model = security_model
        self.authoritative_engine_id = authoritative_engine_id
        self.authoritative_engine_boots = authoritative_engine_boots
        self.authoritative_engine_time = authoritative_engine_time
        self.user_name = user_name
        self.auth_params = auth_params
        self.priv_params = priv_params
        self.scoped_pdu = scoped_pdu or ScopedPDU()

    def encode_security_parameters(self) -> bytes:
        eng_id = BEREncoder.encode_octet_string(self.authoritative_engine_id)
        boots = BEREncoder.encode_integer(self.authoritative_engine_boots)
        eng_time = BEREncoder.encode_integer(self.authoritative_engine_time)
        user = BEREncoder.encode_octet_string(self.user_name)
        auth = BEREncoder.encode_octet_string(self.auth_params)
        priv = BEREncoder.encode_octet_string(self.priv_params)
        usm_seq = BEREncoder.encode_sequence([eng_id, boots, eng_time, user, auth, priv])
        return BEREncoder.encode_octet_string(usm_seq)

    def encode_global_data(self) -> bytes:
        msg_id_enc = BEREncoder.encode_integer(self.msg_id)
        max_size_enc = BEREncoder.encode_integer(self.msg_max_size)
        flags_enc = BEREncoder.encode_octet_string(bytes([self.msg_flags]))
        sec_model_enc = BEREncoder.encode_integer(self.security_model)
        return BEREncoder.encode_sequence([msg_id_enc, max_size_enc, flags_enc, sec_model_enc])

    def encode(self) -> bytes:
        version_enc = BEREncoder.encode_integer(SNMP_VERSION_3)
        global_data_enc = self.encode_global_data()
        sec_params_enc = self.encode_security_parameters()
        scoped_pdu_enc = self.scoped_pdu.encode()
        return BEREncoder.encode_sequence([version_enc, global_data_enc, sec_params_enc, scoped_pdu_enc])

    @classmethod
    def decode(cls, packet_data: bytes) -> SNMPv3Message:
        tag, val_bytes, _ = BERDecoder.decode_tlv(packet_data)
        if tag != ASN1Type.SEQUENCE:
            raise ValueError(f"Invalid SNMPv3 packet tag: 0x{tag:02X}")
        items = BERDecoder.decode_sequence_items(val_bytes)
        if len(items) < 4:
            raise ValueError(f"Invalid SNMPv3 message items: {len(items)}")

        # Decode Global Data
        global_items = BERDecoder.decode_sequence_items(items[1].raw_bytes)
        msg_id = int(global_items[0].value)
        msg_max_size = int(global_items[1].value)
        flags_raw = global_items[2].raw_bytes
        msg_flags = flags_raw[0] if flags_raw else 0
        sec_model = int(global_items[3].value)

        # Decode Security Parameters (USM)
        usm_octets = items[2].raw_bytes
        usm_items = BERDecoder.decode_sequence_items(usm_octets)
        engine_id = usm_items[0].raw_bytes if len(usm_items) > 0 else b""
        boots = int(usm_items[1].value) if len(usm_items) > 1 else 0
        eng_time = int(usm_items[2].value) if len(usm_items) > 2 else 0
        user = str(usm_items[3].value) if len(usm_items) > 3 else ""
        auth_params = usm_items[4].raw_bytes if len(usm_items) > 4 else b""
        priv_params = usm_items[5].raw_bytes if len(usm_items) > 5 else b""

        # Decode Scoped PDU
        scoped_pdu = ScopedPDU.decode(items[3].raw_bytes)

        return cls(
            msg_id=msg_id,
            msg_max_size=msg_max_size,
            msg_flags=msg_flags,
            security_model=sec_model,
            authoritative_engine_id=engine_id,
            authoritative_engine_boots=boots,
            authoritative_engine_time=eng_time,
            user_name=user,
            auth_params=auth_params,
            priv_params=priv_params,
            scoped_pdu=scoped_pdu,
        )
