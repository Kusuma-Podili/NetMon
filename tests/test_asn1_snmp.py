"""
Unit Tests: ASN.1 BER Codec and SNMP Protocols
"""

import unittest
from netmonitor.protocols.asn1 import ASN1Type, BEREncoder, BERDecoder, OID
from netmonitor.protocols.snmp_v1_v2c import (
    SNMPv1v2cCodec,
    SNMPMessage,
    SNMPPDU,
    SNMPVariableBinding,
    SNMP_PDU_GET_REQUEST,
    SNMP_PDU_GET_RESPONSE,
)
from netmonitor.protocols.snmp_v3 import SNMPv3USM, SNMPv3Message, ScopedPDU


class TestASN1AndSNMP(unittest.TestCase):
    def test_asn1_integer_encoding_decoding(self):
        test_values = [0, 42, 127, 128, 255, 1000, 65535, 1000000, -1, -128, -500]
        for val in test_values:
            encoded = BEREncoder.encode_integer(val)
            tag, raw_val, _ = BERDecoder.decode_tlv(encoded)
            self.assertEqual(tag, ASN1Type.INTEGER)
            decoded = BERDecoder.decode_integer(raw_val, signed=True)
            self.assertEqual(decoded, val, f"Failed for value {val}")

    def test_asn1_oid_encoding_decoding(self):
        oid_strings = [
            "1.3.6.1.2.1.1.1.0",
            "1.3.6.1.4.1.9.9.109.1.1.1.1.5.1",
            "1.3.6.1.2.1.31.1.1.1.6",
            "2.5.4.3",
        ]
        for s in oid_strings:
            orig_oid = OID(s)
            encoded = BEREncoder.encode_oid(orig_oid)
            tag, raw_val, _ = BERDecoder.decode_tlv(encoded)
            self.assertEqual(tag, ASN1Type.OBJECT_IDENTIFIER)
            decoded_oid = BERDecoder.decode_oid(raw_val)
            self.assertEqual(str(decoded_oid), str(orig_oid))

    def test_asn1_octet_string(self):
        text = "NetMonitor Enterprise SNMP Agent"
        encoded = BEREncoder.encode_octet_string(text)
        tag, raw_val, _ = BERDecoder.decode_tlv(encoded)
        self.assertEqual(tag, ASN1Type.OCTET_STRING)
        self.assertEqual(raw_val.decode("utf-8"), text)

    def test_snmp_v2c_get_request_roundtrip(self):
        req = SNMPv1v2cCodec.create_get_request(
            community="public",
            oids=["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"],
        )
        packet_bytes = req.encode()
        self.assertGreater(len(packet_bytes), 20)

        # Decode packet
        decoded_msg = SNMPMessage.decode(packet_bytes)
        self.assertEqual(decoded_msg.version, 1)  # SNMPv2c = 1
        self.assertEqual(decoded_msg.community, "public")
        self.assertEqual(decoded_msg.pdu.pdu_type, SNMP_PDU_GET_REQUEST)
        self.assertEqual(len(decoded_msg.pdu.varbinds), 2)
        self.assertEqual(str(decoded_msg.pdu.varbinds[0].oid), ".1.3.6.1.2.1.1.1.0")

    def test_snmp_v2c_response_generation(self):
        req = SNMPv1v2cCodec.create_get_request(community="private", oids=["1.3.6.1.2.1.1.3.0"])
        resp_vbs = [SNMPVariableBinding(oid="1.3.6.1.2.1.1.3.0", value=123456, value_type=ASN1Type.TIMETICKS)]
        resp_msg = SNMPv1v2cCodec.create_response(req, resp_vbs)
        encoded_resp = resp_msg.encode()

        decoded_resp = SNMPMessage.decode(encoded_resp)
        self.assertEqual(decoded_resp.pdu.pdu_type, SNMP_PDU_GET_RESPONSE)
        self.assertEqual(len(decoded_resp.pdu.varbinds), 1)
        self.assertEqual(decoded_resp.pdu.varbinds[0].value, 123456)
        self.assertEqual(decoded_resp.pdu.varbinds[0].value_type, ASN1Type.TIMETICKS)

    def test_snmp_v3_usm_key_localization(self):
        engine_id = SNMPv3USM.generate_engine_id(enterprise_id=54321, ip_address="192.168.1.1")
        self.assertEqual(len(engine_id), 9)

        loc_key_sha = SNMPv3USM.password_to_key("SHA256", "SuperSecretPass", engine_id)
        self.assertGreater(len(loc_key_sha), 0)

        msg = b"SNMPv3 Test Message Payload"
        hmac_digest = SNMPv3USM.compute_hmac("SHA256", loc_key_sha, msg)
        self.assertEqual(len(hmac_digest), 24)


if __name__ == "__main__":
    unittest.main()
