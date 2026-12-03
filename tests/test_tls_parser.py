"""
test_tls_parser.py — Unit tests for TLS record layer and ClientHello dissector.
"""

from __future__ import annotations

import struct
from pcap_ai_parser.analyzer.tls_parser import TlsParser, TlsRecord


def test_is_tls_payload_invalid():
    assert TlsParser.is_tls_payload(b"") is False
    assert TlsParser.is_tls_payload(b"GET / HTTP/1.1\r\n") is False
    assert TlsParser.is_tls_payload(b"\x16\x01\x00") is False  # too short


def test_is_tls_payload_valid():
    # 0x16 = Handshake, 0x0303 = TLS 1.2, length = 10
    hdr = b"\x16\x03\x03\x00\x0a" + b"0123456789"
    assert TlsParser.is_tls_payload(hdr) is True


def test_parse_tls_application_data():
    # ContentType 23 (App Data), TLS 1.3 (0x0303 record version for backwards compat), 16 bytes
    payload = b"\x17\x03\x03\x00\x10" + b"ENCRYPTEDPAYLOAD"
    records = TlsParser.parse_records(payload)
    assert len(records) == 1
    rec = records[0]
    assert rec.content_type == 23
    assert rec.content_type_name == "ApplicationData"
    assert rec.is_application_data is True
    assert rec.length == 16
    assert rec.version_name == "TLS 1.2"


def test_parse_tls_client_hello_with_sni():
    # Construct a minimal valid ClientHello with SNI extension
    sni_hostname = b"secure-bank.example.com"
    sni_ext_data = (
        struct.pack("!H", len(sni_hostname) + 3)  # server_name_list_length
        + b"\x00"  # host_name type
        + struct.pack("!H", len(sni_hostname))
        + sni_hostname
    )
    ext_block = (
        struct.pack("!H", 0x0000)  # ext_type: server_name
        + struct.pack("!H", len(sni_ext_data))
        + sni_ext_data
    )

    client_version = b"\x03\x03"
    random_bytes = b"\xaa" * 32
    session_id = b"\x00"  # 0 length
    ciphers = struct.pack("!H", 2) + struct.pack("!H", 0x1301)  # TLS_AES_128_GCM_SHA256
    compression = b"\x01\x00"  # 1 compression method: null
    extensions = struct.pack("!H", len(ext_block)) + ext_block

    hs_body = client_version + random_bytes + session_id + ciphers + compression + extensions
    hs_header = b"\x01" + struct.pack("!I", len(hs_body))[1:]  # 0x01 (ClientHello) + 3-byte len
    record_payload = hs_header + hs_body
    tls_frame = b"\x16\x03\x01" + struct.pack("!H", len(record_payload)) + record_payload

    records = TlsParser.parse_records(tls_frame)
    assert len(records) == 1
    rec = records[0]
    assert rec.content_type == 22
    assert rec.is_client_hello is True
    assert rec.sni == "secure-bank.example.com"
    assert len(rec.cipher_suites) == 1
    assert rec.cipher_suites[0] == 0x1301
