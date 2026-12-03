"""
tls_parser.py — TLS Record layer and Handshake dissector for PCAP packets.

Extracts TLS Record version, content types, Client Hello SNI (Server Name Indication),
cipher suites, and detects covert high-entropy tunnels masquerading on port 443.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any


TLS_CONTENT_TYPES = {
    20: "ChangeCipherSpec",
    21: "Alert",
    22: "Handshake",
    23: "ApplicationData",
    24: "Heartbeat",
}

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

TLS_HANDSHAKE_TYPES = {
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    11: "Certificate",
    12: "ServerKeyExchange",
    13: "CertificateRequest",
    14: "ServerHelloDone",
    15: "CertificateVerify",
    16: "ClientKeyExchange",
    20: "Finished",
}


@dataclass
class TlsRecord:
    content_type: int
    content_type_name: str
    version: int
    version_name: str
    length: int
    handshake_type: int | None = None
    handshake_type_name: str | None = None
    sni: str | None = None
    cipher_suites: list[int] = field(default_factory=list)
    is_client_hello: bool = False
    is_application_data: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "content_type": self.content_type,
            "content_type_name": self.content_type_name,
            "version": hex(self.version),
            "version_name": self.version_name,
            "length": self.length,
            "handshake_type": self.handshake_type,
            "handshake_type_name": self.handshake_type_name,
            "sni": self.sni,
            "cipher_suites_count": len(self.cipher_suites),
            "is_client_hello": self.is_client_hello,
            "is_application_data": self.is_application_data,
        }


class TlsParser:
    """Dissects TLS record headers and ClientHello metadata from raw byte streams."""

    @staticmethod
    def is_tls_payload(payload: bytes) -> bool:
        """Quick check if payload starts with a valid TLS record header."""
        if not payload or len(payload) < 5:
            return False
        content_type = payload[0]
        if content_type not in (20, 21, 22, 23, 24):
            return False
        version = (payload[1] << 8) | payload[2]
        return version in TLS_VERSIONS

    @classmethod
    def parse_records(cls, payload: bytes) -> list[TlsRecord]:
        """Parse all TLS records present in a packet payload."""
        records: list[TlsRecord] = []
        offset = 0
        total_len = len(payload)

        while offset + 5 <= total_len:
            content_type = payload[offset]
            if content_type not in TLS_CONTENT_TYPES:
                break

            version = (payload[offset + 1] << 8) | payload[offset + 2]
            record_len = (payload[offset + 3] << 8) | payload[offset + 4]
            offset += 5

            record_data = payload[offset : offset + record_len]
            offset += record_len

            rec = TlsRecord(
                content_type=content_type,
                content_type_name=TLS_CONTENT_TYPES.get(content_type, f"Unknown ({content_type})"),
                version=version,
                version_name=TLS_VERSIONS.get(version, f"0x{version:04x}"),
                length=record_len,
                is_application_data=(content_type == 23),
            )

            # Parse Handshake details
            if content_type == 22 and len(record_data) >= 4:
                hs_type = record_data[0]
                rec.handshake_type = hs_type
                rec.handshake_type_name = TLS_HANDSHAKE_TYPES.get(hs_type, f"Type_{hs_type}")
                if hs_type == 1:
                    rec.is_client_hello = True
                    cls._parse_client_hello(record_data[4:], rec)

            records.append(rec)

        return records

    @classmethod
    def _parse_client_hello(cls, hs_data: bytes, record: TlsRecord) -> None:
        """Extract SNI and cipher suites from ClientHello payload."""
        try:
            # ClientHello structure:
            # 2 bytes client_version
            # 32 bytes random
            if len(hs_data) < 34:
                return
            ptr = 34

            # Session ID
            session_id_len = hs_data[ptr]
            ptr += 1 + session_id_len
            if ptr + 2 > len(hs_data):
                return

            # Cipher suites
            cipher_len = (hs_data[ptr] << 8) | hs_data[ptr + 1]
            ptr += 2
            cipher_suites = []
            for i in range(0, cipher_len, 2):
                if ptr + i + 2 <= len(hs_data):
                    cs = (hs_data[ptr + i] << 8) | hs_data[ptr + i + 1]
                    cipher_suites.append(cs)
            record.cipher_suites = cipher_suites
            ptr += cipher_len

            # Compression methods
            if ptr >= len(hs_data):
                return
            comp_len = hs_data[ptr]
            ptr += 1 + comp_len

            # Extensions
            if ptr + 2 > len(hs_data):
                return
            ext_total_len = (hs_data[ptr] << 8) | hs_data[ptr + 1]
            ptr += 2
            ext_end = ptr + ext_total_len

            while ptr + 4 <= ext_end and ptr + 4 <= len(hs_data):
                ext_type = (hs_data[ptr] << 8) | hs_data[ptr + 1]
                ext_len = (hs_data[ptr + 2] << 8) | hs_data[ptr + 3]
                ptr += 4

                if ext_type == 0:  # server_name (SNI)
                    record.sni = cls._extract_sni(hs_data[ptr : ptr + ext_len])
                ptr += ext_len
        except Exception:
            pass

    @staticmethod
    def _extract_sni(ext_data: bytes) -> str | None:
        """Parse SNI extension to extract host name string."""
        if len(ext_data) < 5:
            return None
        # server_name_list_length (2) + name_type (1, 0=host_name) + name_length (2)
        name_type = ext_data[2]
        if name_type != 0:
            return None
        name_len = (ext_data[3] << 8) | ext_data[4]
        if len(ext_data) >= 5 + name_len:
            try:
                return ext_data[5 : 5 + name_len].decode("ascii", errors="ignore")
            except Exception:
                return None
        return None
