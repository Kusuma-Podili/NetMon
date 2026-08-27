"""
ASN.1 BER (Basic Encoding Rules) Codec
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements RFC 1157 / ITU-T X.690 compliant ASN.1 BER serialization,
tag parsing, length decoding, OID sub-identifier encoding, and value extraction
for SNMP v1, v2c, and v3 network management protocols.
"""

from __future__ import annotations
import struct
from enum import IntEnum
from typing import List, Tuple, Union, Any, Optional


class ASN1Class(IntEnum):
    UNIVERSAL = 0x00
    APPLICATION = 0x40
    CONTEXT_SPECIFIC = 0x80
    PRIVATE = 0xC0


class ASN1Type(IntEnum):
    # Universal Types
    BOOLEAN = 0x01
    INTEGER = 0x02
    BIT_STRING = 0x03
    OCTET_STRING = 0x04
    NULL = 0x05
    OBJECT_IDENTIFIER = 0x06
    SEQUENCE = 0x30
    SET = 0x31

    # SNMP Application-Specific Types (RFC 1155 / RFC 1902)
    IP_ADDRESS = 0x40
    COUNTER32 = 0x41
    GAUGE32 = 0x42
    TIMETICKS = 0x43
    OPAQUE = 0x44
    NSAP_ADDRESS = 0x45
    COUNTER64 = 0x46
    UINT32 = 0x47

    # SNMP PDU Types (Context-Specific)
    GET_REQUEST = 0xA0
    GET_NEXT_REQUEST = 0xA1
    GET_RESPONSE = 0xA2
    SET_REQUEST = 0xA3
    TRAP_V1 = 0xA4
    GET_BULK_REQUEST = 0xA5
    INFORM_REQUEST = 0xA6
    TRAP_V2 = 0xA7
    REPORT = 0xA8

    # SNMP Exceptions
    NO_SUCH_OBJECT = 0x80
    NO_SUCH_INSTANCE = 0x81
    END_OF_MIB_VIEW = 0x82


class OID:
    """Represents an ASN.1 Object Identifier (e.g. 1.3.6.1.2.1.1.1.0)."""

    def __init__(self, oid_input: Union[str, List[int], Tuple[int, ...]]):
        if isinstance(oid_input, str):
            clean = oid_input.strip().lstrip(".")
            if not clean:
                self.nodes: Tuple[int, ...] = ()
            else:
                self.nodes = tuple(int(x) for x in clean.split("."))
        elif isinstance(oid_input, (list, tuple)):
            self.nodes = tuple(int(x) for x in oid_input)
        else:
            raise ValueError(f"Invalid OID initializer: {oid_input}")

    def __str__(self) -> str:
        return "." + ".".join(str(n) for n in self.nodes) if self.nodes else "."

    def __repr__(self) -> str:
        return f"OID('{self}')"

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, OID):
            return self.nodes == other.nodes
        if isinstance(other, str):
            return str(self) == other or str(self).lstrip(".") == other.lstrip(".")
        return False

    def __hash__(self) -> int:
        return hash(self.nodes)

    def __lt__(self, other: OID) -> bool:
        return self.nodes < other.nodes

    def starts_with(self, prefix: OID) -> bool:
        if len(prefix.nodes) > len(self.nodes):
            return False
        return self.nodes[: len(prefix.nodes)] == prefix.nodes

    def append(self, *sub_ids: int) -> OID:
        return OID(self.nodes + tuple(sub_ids))

    def parent(self) -> Optional[OID]:
        if len(self.nodes) <= 1:
            return None
        return OID(self.nodes[:-1])


class ASN1Value:
    """Encapsulates a decoded ASN.1 Value."""

    def __init__(self, tag: int, value: Any, raw_bytes: bytes = b""):
        self.tag = tag
        self.value = value
        self.raw_bytes = raw_bytes

    def __repr__(self) -> str:
        tag_name = ASN1Type(self.tag).name if self.tag in ASN1Type._value2member_map_ else f"0x{self.tag:02X}"
        return f"ASN1Value(tag={tag_name}, value={self.value!r})"


class BEREncoder:
    """Encodes Python primitives into ASN.1 BER byte arrays."""

    @staticmethod
    def encode_length(length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        length_bytes = []
        temp = length
        while temp > 0:
            length_bytes.append(temp & 0xFF)
            temp >>= 8
        length_bytes.reverse()
        return bytes([0x80 | len(length_bytes)]) + bytes(length_bytes)

    @staticmethod
    def encode_tlv(tag: int, value_bytes: bytes) -> bytes:
        return bytes([tag]) + BEREncoder.encode_length(len(value_bytes)) + value_bytes

    @staticmethod
    def encode_integer(val: int, tag: int = ASN1Type.INTEGER) -> bytes:
        if val == 0:
            return bytes([tag, 1, 0])
        # Two's complement representation
        is_neg = val < 0
        if is_neg:
            val = (1 << (val.bit_length() + 8)) + val
        byte_len = (val.bit_length() + 8) // 8
        val_bytes = val.to_bytes(byte_len, byteorder="big", signed=is_neg)
        # Normalize leading zeros
        if not is_neg and val_bytes[0] >= 0x80:
            val_bytes = b"\x00" + val_bytes
        return BEREncoder.encode_tlv(tag, val_bytes)

    @staticmethod
    def encode_octet_string(val: Union[str, bytes], tag: int = ASN1Type.OCTET_STRING) -> bytes:
        if isinstance(val, str):
            val_bytes = val.encode("utf-8")
        else:
            val_bytes = val
        return BEREncoder.encode_tlv(tag, val_bytes)

    @staticmethod
    def encode_null(tag: int = ASN1Type.NULL) -> bytes:
        return bytes([tag, 0])

    @staticmethod
    def encode_oid(oid: Union[str, OID], tag: int = ASN1Type.OBJECT_IDENTIFIER) -> bytes:
        if isinstance(oid, str):
            oid = OID(oid)
        nodes = list(oid.nodes)
        if len(nodes) < 2:
            raise ValueError(f"OID must have at least 2 nodes, got {nodes}")

        # First byte encodes 40 * node[0] + node[1]
        first_byte = 40 * nodes[0] + nodes[1]
        encoded = bytearray([first_byte])

        for sub_id in nodes[2:]:
            if sub_id < 128:
                encoded.append(sub_id)
            else:
                chunks = []
                temp = sub_id
                while temp > 0:
                    chunks.append(temp & 0x7F)
                    temp >>= 7
                chunks.reverse()
                for i in range(len(chunks) - 1):
                    chunks[i] |= 0x80
                encoded.extend(chunks)

        return BEREncoder.encode_tlv(tag, bytes(encoded))

    @staticmethod
    def encode_ip_address(ip_str: str) -> bytes:
        parts = [int(p) for p in ip_str.split(".")]
        if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
            raise ValueError(f"Invalid IPv4 address: {ip_str}")
        return BEREncoder.encode_tlv(ASN1Type.IP_ADDRESS, bytes(parts))

    @staticmethod
    def encode_sequence(encoded_items: List[bytes], tag: int = ASN1Type.SEQUENCE) -> bytes:
        payload = b"".join(encoded_items)
        return BEREncoder.encode_tlv(tag, payload)


class BERDecoder:
    """Decodes ASN.1 BER encoded bytes into structured Python values."""

    @staticmethod
    def decode_length(data: bytes, offset: int = 0) -> Tuple[int, int]:
        """Returns (length, header_bytes_consumed)."""
        if offset >= len(data):
            raise ValueError("Buffer underflow reading ASN.1 length")
        first_byte = data[offset]
        if first_byte < 0x80:
            return first_byte, 1
        num_octets = first_byte & 0x7F
        if num_octets == 0:
            raise ValueError("Indefinite length encoding not supported")
        if offset + 1 + num_octets > len(data):
            raise ValueError("Buffer underflow reading multibyte ASN.1 length")
        length = 0
        for i in range(num_octets):
            length = (length << 8) | data[offset + 1 + i]
        return length, 1 + num_octets

    @staticmethod
    def decode_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
        """Returns (tag, value_bytes, total_bytes_consumed)."""
        if offset >= len(data):
            raise ValueError("Buffer underflow reading ASN.1 tag")
        tag = data[offset]
        length, len_size = BERDecoder.decode_length(data, offset + 1)
        val_start = offset + 1 + len_size
        val_end = val_start + length
        if val_end > len(data):
            raise ValueError(f"BER payload underflow: expected {length} bytes, available {len(data) - val_start}")
        return tag, data[val_start:val_end], 1 + len_size + length

    @staticmethod
    def decode_integer(val_bytes: bytes, signed: bool = True) -> int:
        if not val_bytes:
            return 0
        return int.from_bytes(val_bytes, byteorder="big", signed=signed)

    @staticmethod
    def decode_oid(val_bytes: bytes) -> OID:
        if not val_bytes:
            return OID(())
        first_byte = val_bytes[0]
        nodes = [first_byte // 40, first_byte % 40]
        idx = 1
        while idx < len(val_bytes):
            sub_id = 0
            while idx < len(val_bytes):
                b = val_bytes[idx]
                idx += 1
                sub_id = (sub_id << 7) | (b & 0x7F)
                if not (b & 0x80):
                    break
            nodes.append(sub_id)
        return OID(nodes)

    @staticmethod
    def decode_ip_address(val_bytes: bytes) -> str:
        if len(val_bytes) != 4:
            return "0.0.0.0"
        return f"{val_bytes[0]}.{val_bytes[1]}.{val_bytes[2]}.{val_bytes[3]}"

    @classmethod
    def decode_sequence_items(cls, val_bytes: bytes) -> List[ASN1Value]:
        items: List[ASN1Value] = []
        offset = 0
        while offset < len(val_bytes):
            tag, raw_val, consumed = cls.decode_tlv(val_bytes, offset)
            offset += consumed
            decoded_val: Any = raw_val

            if tag == ASN1Type.INTEGER:
                decoded_val = cls.decode_integer(raw_val, signed=True)
            elif tag in (ASN1Type.COUNTER32, ASN1Type.GAUGE32, ASN1Type.TIMETICKS, ASN1Type.UINT32, ASN1Type.COUNTER64):
                decoded_val = cls.decode_integer(raw_val, signed=False)
            elif tag == ASN1Type.OCTET_STRING:
                try:
                    decoded_val = raw_val.decode("utf-8")
                except UnicodeDecodeError:
                    decoded_val = raw_val
            elif tag == ASN1Type.OBJECT_IDENTIFIER:
                decoded_val = cls.decode_oid(raw_val)
            elif tag == ASN1Type.IP_ADDRESS:
                decoded_val = cls.decode_ip_address(raw_val)
            elif tag == ASN1Type.NULL:
                decoded_val = None
            elif tag in (ASN1Type.SEQUENCE, ASN1Type.SET):
                decoded_val = cls.decode_sequence_items(raw_val)

            items.append(ASN1Value(tag, decoded_val, raw_val))
        return items
