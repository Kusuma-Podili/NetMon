"""
SNMP v1 and v2c Protocol Codec
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements RFC 1157 (SNMPv1) and RFC 1905 / RFC 3416 (SNMPv2c) PDU construction,
BER serializing, variable binding encoding, and response decoding.
"""

from __future__ import annotations
from typing import List, Tuple, Any, Optional, Union
import struct
import random

from netmonitor.protocols.asn1 import (
    ASN1Type,
    ASN1Value,
    BERDecoder,
    BEREncoder,
    OID,
)

SNMP_VERSION_1 = 0
SNMP_VERSION_2C = 1
SNMP_VERSION_3 = 3

SNMP_PDU_GET_REQUEST = 0xA0
SNMP_PDU_GET_NEXT_REQUEST = 0xA1
SNMP_PDU_GET_RESPONSE = 0xA2
SNMP_PDU_SET_REQUEST = 0xA3
SNMP_PDU_TRAP_V1 = 0xA4
SNMP_PDU_GET_BULK_REQUEST = 0xA5
SNMP_PDU_INFORM_REQUEST = 0xA6
SNMP_PDU_TRAP_V2 = 0xA7
SNMP_PDU_REPORT = 0xA8

# SNMP Error Statuses (RFC 1905)
ERROR_STATUS_NO_ERROR = 0
ERROR_STATUS_TOO_BIG = 1
ERROR_STATUS_NO_SUCH_NAME = 2
ERROR_STATUS_BAD_VALUE = 3
ERROR_STATUS_READ_ONLY = 4
ERROR_STATUS_GEN_ERR = 5
ERROR_STATUS_NO_ACCESS = 6
ERROR_STATUS_WRONG_TYPE = 7
ERROR_STATUS_WRONG_LENGTH = 8
ERROR_STATUS_WRONG_ENCODING = 9
ERROR_STATUS_WRONG_VALUE = 10
ERROR_STATUS_NO_CREATION = 11
ERROR_STATUS_INCONSISTENT_VALUE = 12
ERROR_STATUS_RESOURCE_UNAVAILABLE = 13
ERROR_STATUS_COMMIT_FAILED = 14
ERROR_STATUS_UNDO_FAILED = 15
ERROR_STATUS_AUTHORIZATION_ERROR = 16
ERROR_STATUS_NOT_WRITABLE = 17
ERROR_STATUS_INCONSISTENT_NAME = 18

ERROR_NAMES = {
    0: "noError",
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}


class SNMPVariableBinding:
    """Represents an SNMP VarBind (OID -> Value)."""

    def __init__(self, oid: Union[str, OID], value: Any = None, value_type: int = ASN1Type.NULL):
        self.oid = OID(oid) if isinstance(oid, str) else oid
        self.value = value
        self.value_type = value_type

    def __repr__(self) -> str:
        return f"VarBind(oid={self.oid}, val={self.value!r}, type=0x{self.value_type:02X})"

    def encode(self) -> bytes:
        oid_bytes = BEREncoder.encode_oid(self.oid)
        if self.value is None or self.value_type == ASN1Type.NULL:
            val_bytes = BEREncoder.encode_null()
        elif self.value_type == ASN1Type.INTEGER:
            val_bytes = BEREncoder.encode_integer(int(self.value))
        elif self.value_type == ASN1Type.OCTET_STRING:
            val_bytes = BEREncoder.encode_octet_string(self.value)
        elif self.value_type == ASN1Type.OBJECT_IDENTIFIER:
            val_bytes = BEREncoder.encode_oid(self.value)
        elif self.value_type == ASN1Type.IP_ADDRESS:
            val_bytes = BEREncoder.encode_ip_address(str(self.value))
        elif self.value_type in (ASN1Type.COUNTER32, ASN1Type.GAUGE32, ASN1Type.TIMETICKS, ASN1Type.UINT32, ASN1Type.COUNTER64):
            val_bytes = BEREncoder.encode_integer(int(self.value), tag=self.value_type)
        else:
            val_bytes = BEREncoder.encode_octet_string(str(self.value))
        return BEREncoder.encode_sequence([oid_bytes, val_bytes])

    @classmethod
    def decode(cls, varbind_bytes: bytes) -> SNMPVariableBinding:
        items = BERDecoder.decode_sequence_items(varbind_bytes)
        if len(items) < 2:
            raise ValueError(f"VarBind must have OID and Value, got {len(items)} items")
        oid_item = items[0]
        val_item = items[1]
        oid = oid_item.value if isinstance(oid_item.value, OID) else OID(str(oid_item.value))
        return cls(oid=oid, value=val_item.value, value_type=val_item.tag)


class SNMPPDU:
    """Represents an SNMP Protocol Data Unit."""

    def __init__(
        self,
        pdu_type: int = SNMP_PDU_GET_REQUEST,
        request_id: Optional[int] = None,
        error_status: int = ERROR_STATUS_NO_ERROR,
        error_index: int = 0,
        varbinds: Optional[List[SNMPVariableBinding]] = None,
        non_repeaters: int = 0,
        max_repetitions: int = 10,
    ):
        self.pdu_type = pdu_type
        self.request_id = request_id if request_id is not None else random.randint(1, 0x7FFFFFFF)
        self.error_status = error_status
        self.error_index = error_index
        self.varbinds = varbinds or []
        self.non_repeaters = non_repeaters
        self.max_repetitions = max_repetitions

    def encode(self) -> bytes:
        req_id_bytes = BEREncoder.encode_integer(self.request_id)
        if self.pdu_type == SNMP_PDU_GET_BULK_REQUEST:
            err_stat_bytes = BEREncoder.encode_integer(self.non_repeaters)
            err_idx_bytes = BEREncoder.encode_integer(self.max_repetitions)
        else:
            err_stat_bytes = BEREncoder.encode_integer(self.error_status)
            err_idx_bytes = BEREncoder.encode_integer(self.error_index)

        varbind_bytes_list = [vb.encode() for vb in self.varbinds]
        varbind_list_encoded = BEREncoder.encode_sequence(varbind_bytes_list)

        pdu_payload = req_id_bytes + err_stat_bytes + err_idx_bytes + varbind_list_encoded
        return BEREncoder.encode_tlv(self.pdu_type, pdu_payload)

    @classmethod
    def decode(cls, pdu_tag: int, pdu_bytes: bytes) -> SNMPPDU:
        items = BERDecoder.decode_sequence_items(pdu_bytes)
        if len(items) < 4:
            raise ValueError(f"Malformed SNMP PDU, expected 4 items, got {len(items)}")
        request_id = int(items[0].value)
        error_status = int(items[1].value)
        error_index = int(items[2].value)
        varbinds_seq = items[3].raw_bytes
        vb_items = BERDecoder.decode_sequence_items(varbinds_seq)
        varbinds = [SNMPVariableBinding.decode(vb.raw_bytes) for vb in vb_items]

        pdu = cls(
            pdu_type=pdu_tag,
            request_id=request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=varbinds,
        )
        if pdu_tag == SNMP_PDU_GET_BULK_REQUEST:
            pdu.non_repeaters = error_status
            pdu.max_repetitions = error_index
        return pdu


class SNMPMessage:
    """Represents a complete SNMP v1 or v2c Message Packet."""

    def __init__(self, version: int = SNMP_VERSION_2C, community: str = "public", pdu: Optional[SNMPPDU] = None):
        self.version = version
        self.community = community
        self.pdu = pdu or SNMPPDU()

    def encode(self) -> bytes:
        version_bytes = BEREncoder.encode_integer(self.version)
        community_bytes = BEREncoder.encode_octet_string(self.community)
        pdu_bytes = self.pdu.encode()
        return BEREncoder.encode_sequence([version_bytes, community_bytes, pdu_bytes])

    @classmethod
    def decode(cls, packet_data: bytes) -> SNMPMessage:
        tag, val_bytes, _ = BERDecoder.decode_tlv(packet_data)
        if tag != ASN1Type.SEQUENCE:
            raise ValueError(f"Invalid SNMP packet, root tag must be SEQUENCE (0x30), got 0x{tag:02X}")
        items = BERDecoder.decode_sequence_items(val_bytes)
        if len(items) < 3:
            raise ValueError(f"Invalid SNMP Message, expected 3 elements (version, community, PDU), got {len(items)}")
        version = int(items[0].value)
        community = str(items[1].value)
        pdu_item = items[2]
        pdu = SNMPPDU.decode(pdu_item.tag, pdu_item.raw_bytes)
        return cls(version=version, community=community, pdu=pdu)


class SNMPv1v2cCodec:
    """Helper factory for creating SNMP queries and responses."""

    @staticmethod
    def create_get_request(community: str = "public", oids: Optional[List[str]] = None, version: int = SNMP_VERSION_2C) -> SNMPMessage:
        oids = oids or ["1.3.6.1.2.1.1.1.0"]
        vbs = [SNMPVariableBinding(oid=oid) for oid in oids]
        pdu = SNMPPDU(pdu_type=SNMP_PDU_GET_REQUEST, varbinds=vbs)
        return SNMPMessage(version=version, community=community, pdu=pdu)

    @staticmethod
    def create_get_next_request(community: str = "public", oid: str = "1.3.6.1.2.1", version: int = SNMP_VERSION_2C) -> SNMPMessage:
        pdu = SNMPPDU(pdu_type=SNMP_PDU_GET_NEXT_REQUEST, varbinds=[SNMPVariableBinding(oid=oid)])
        return SNMPMessage(version=version, community=community, pdu=pdu)

    @staticmethod
    def create_get_bulk_request(community: str = "public", non_repeaters: int = 0, max_repetitions: int = 10, oids: Optional[List[str]] = None) -> SNMPMessage:
        oids = oids or ["1.3.6.1.2.1.2.2.1"]
        vbs = [SNMPVariableBinding(oid=oid) for oid in oids]
        pdu = SNMPPDU(pdu_type=SNMP_PDU_GET_BULK_REQUEST, non_repeaters=non_repeaters, max_repetitions=max_repetitions, varbinds=vbs)
        return SNMPMessage(version=SNMP_VERSION_2C, community=community, pdu=pdu)

    @staticmethod
    def create_response(request_msg: SNMPMessage, varbinds: List[SNMPVariableBinding], error_status: int = ERROR_STATUS_NO_ERROR, error_index: int = 0) -> SNMPMessage:
        pdu = SNMPPDU(
            pdu_type=SNMP_PDU_GET_RESPONSE,
            request_id=request_msg.pdu.request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=varbinds,
        )
        return SNMPMessage(version=request_msg.version, community=request_msg.community, pdu=pdu)
