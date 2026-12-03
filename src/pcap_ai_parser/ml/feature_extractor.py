"""
feature_extractor.py — Payload and metadata feature engineering for ML models.

Transforms raw PacketRecord objects and decoded artifacts into standardized 16-dimensional
numerical feature vectors for Random Forest and anomaly classification.
"""

from __future__ import annotations

import string
from typing import Any

import numpy as np

from pcap_ai_parser.analyzer.tls_parser import TlsParser
from pcap_ai_parser.intelligence.entropy import calculate_entropy
from pcap_ai_parser.models.packet import PacketRecord


FEATURE_NAMES = [
    "wire_length",
    "payload_length",
    "payload_ratio",
    "entropy",
    "printable_ratio",
    "null_byte_ratio",
    "digit_ratio",
    "special_char_ratio",
    "distinct_byte_count",
    "port_risk_flag",
    "tcp_syn_flag",
    "tcp_fin_rst_flag",
    "ioc_count",
    "encoding_artifacts_count",
    "suspicious_token_count",
    "is_tls_app_data",
]

SENSITIVE_PORTS = {
    21, 23, 69, 135, 139, 445, 1337, 1433, 1521, 3128,
    3306, 3389, 4444, 5432, 5555, 6667, 8080, 8888, 31337,
}

ATTACK_TOKENS = [
    b"select", b"union", b"drop table", b"insert into", b"' or '", b"--",
    b"whoami", b"/bin/sh", b"/bin/bash", b"cmd.exe", b"powershell",
    b"password=", b"passwd", b"admin123", b"authorization: basic",
    b"jndi:ldap", b"eval(", b"<script", b"../", b"..\\",
]


class FeatureExtractor:
    """Extracts standardized numerical feature vectors from network packets."""

    @classmethod
    def get_feature_names(cls) -> list[str]:
        return list(FEATURE_NAMES)

    @classmethod
    def extract_features(
        cls,
        rec: PacketRecord,
        decoded_texts: list[str] | None = None,
        ioc_count: int = 0,
        artifacts_count: int = 0,
    ) -> np.ndarray:
        """Extract a 1D numpy array of 16 features from a PacketRecord."""
        payload = rec.payload or b""
        payload_len = len(payload)
        wire_len = rec.wire_length or (payload_len + 54)
        payload_ratio = round(payload_len / max(wire_len, 1), 4)

        # Entropy
        entropy = calculate_entropy(payload) if payload else 0.0

        # Byte-level proportions
        if payload_len > 0:
            printable_bytes = set(string.printable.encode("ascii"))
            digit_bytes = set(string.digits.encode("ascii"))
            special_bytes = set(b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")

            printable_count = sum(1 for b in payload if b in printable_bytes)
            null_count = payload.count(b"\x00")
            digit_count = sum(1 for b in payload if b in digit_bytes)
            special_count = sum(1 for b in payload if b in special_bytes)
            distinct_bytes = len(set(payload))

            printable_ratio = round(printable_count / payload_len, 4)
            null_byte_ratio = round(null_count / payload_len, 4)
            digit_ratio = round(digit_count / payload_len, 4)
            special_char_ratio = round(special_count / payload_len, 4)
        else:
            printable_ratio = 0.0
            null_byte_ratio = 0.0
            digit_ratio = 0.0
            special_char_ratio = 0.0
            distinct_bytes = 0

        # Port risk
        ports = {rec.src_port or 0, rec.dst_port or 0}
        port_risk_flag = 1.0 if bool(ports & SENSITIVE_PORTS) else 0.0

        # TCP Flags
        tcp_flags = (rec.tcp_flags or "").upper()
        tcp_syn_flag = 1.0 if ("SYN" in tcp_flags and "ACK" not in tcp_flags) else 0.0
        tcp_fin_rst_flag = 1.0 if ("FIN" in tcp_flags or "RST" in tcp_flags) else 0.0

        # Suspicious Token Matches
        suspicious_token_count = 0
        lowered_payload = payload.lower()
        for tok in ATTACK_TOKENS:
            if tok in lowered_payload:
                suspicious_token_count += 1

        if decoded_texts:
            for text in decoded_texts:
                lowered_text = text.lower().encode("ascii", errors="ignore")
                for tok in ATTACK_TOKENS:
                    if tok in lowered_text:
                        suspicious_token_count += 1

        # TLS check
        is_tls_app_data = 0.0
        if payload_len >= 5 and payload[0] == 23 and (payload[1] == 3):
            is_tls_app_data = 1.0

        vector = [
            float(wire_len),
            float(payload_len),
            float(payload_ratio),
            float(round(entropy, 4)),
            float(printable_ratio),
            float(null_byte_ratio),
            float(digit_ratio),
            float(special_char_ratio),
            float(distinct_bytes),
            float(port_risk_flag),
            float(tcp_syn_flag),
            float(tcp_fin_rst_flag),
            float(ioc_count),
            float(artifacts_count),
            float(suspicious_token_count),
            float(is_tls_app_data),
        ]

        return np.array(vector, dtype=np.float32)

    @classmethod
    def extract_batch(cls, records: list[PacketRecord]) -> np.ndarray:
        """Extract a 2D matrix (N, 16) of features from a list of records."""
        if not records:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32)
        vectors = [cls.extract_features(r) for r in records]
        return np.vstack(vectors)
