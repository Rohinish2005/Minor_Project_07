"""
evaluator.py — Comparative evaluation engine: Heuristic vs Machine Learning vs Hybrid.

Computes precision, recall, F1, confusion matrices, and latency metrics across
forensic detection methodologies to satisfy academic evaluation benchmarks.
"""

from __future__ import annotations

import time
from typing import Any

import numpy as np

from pcap_ai_parser.ml.classifier import RandomForestThreatClassifier, get_default_model
from pcap_ai_parser.ml.dataset import generate_synthetic_dataset, train_test_split
from pcap_ai_parser.ml.feature_extractor import FeatureExtractor


class ModelEvaluator:
    """Computes comprehensive evaluation metrics comparing Heuristic vs ML vs Hybrid."""

    @classmethod
    def evaluate_all(cls, test_samples_per_class: int = 80) -> dict[str, Any]:
        X, y, _ = generate_synthetic_dataset(n_samples_per_class=test_samples_per_class, random_seed=99)
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_ratio=0.35, random_seed=99)

        # 1. Train ML model
        t0 = time.perf_counter()
        clf = RandomForestThreatClassifier(n_estimators=15, max_depth=8, random_state=42)
        clf.fit(X_train, y_train)
        training_time_sec = round(time.perf_counter() - t0, 4)

        # 2. Benchmark ML inference
        t0 = time.perf_counter()
        y_pred_ml = clf.predict(X_test)
        ml_inference_time = time.perf_counter() - t0
        ml_latency_us = round((ml_inference_time / len(X_test)) * 1_000_000, 2)
        ml_throughput = int(len(X_test) / max(ml_inference_time, 1e-6))

        # Binary ground truth: 0 = Benign, >0 = Malicious
        y_true_binary = (y_test > 0).astype(int)
        y_pred_ml_binary = (y_pred_ml > 0).astype(int)

        ml_metrics = cls._calculate_metrics(y_true_binary, y_pred_ml_binary)

        # 3. Benchmark Heuristic baseline on the same test set
        t0 = time.perf_counter()
        y_pred_heur_binary = []
        for i in range(len(X_test)):
            # Simulating heuristic rules based on extracted features (tokens, port, entropy)
            row = X_test[i]
            token_cnt = row[14]
            port_risk = row[9]
            entropy = row[3]
            is_tls = row[15]

            # Heuristic decision
            is_susp = (token_cnt > 0) or (port_risk > 0) or (entropy > 6.8 and not is_tls)
            y_pred_heur_binary.append(1 if is_susp else 0)

        heur_inference_time = time.perf_counter() - t0
        heur_latency_us = round((heur_inference_time / len(X_test)) * 1_000_000, 2)
        heur_throughput = int(len(X_test) / max(heur_inference_time, 1e-6))
        heur_metrics = cls._calculate_metrics(y_true_binary, np.array(y_pred_heur_binary))

        # 4. Hybrid (Fusion) decision
        y_pred_hybrid = np.maximum(y_pred_ml_binary, np.array(y_pred_heur_binary))
        hybrid_metrics = cls._calculate_metrics(y_true_binary, y_pred_hybrid)

        return {
            "test_samples_count": len(X_test),
            "training_samples_count": len(X_train),
            "training_time_seconds": training_time_sec,
            "models": {
                "heuristic_baseline": {
                    "name": "Heuristic Rule Scorer (Regex + CVSS)",
                    "latency_us_per_packet": heur_latency_us,
                    "throughput_packets_per_sec": heur_throughput,
                    **heur_metrics,
                },
                "random_forest_ml": {
                    "name": "Random Forest Threat Classifier (15 Trees)",
                    "latency_us_per_packet": ml_latency_us,
                    "throughput_packets_per_sec": ml_throughput,
                    **ml_metrics,
                },
                "hybrid_ensemble": {
                    "name": "Hybrid Decision Fusion (Heuristic + ML)",
                    "latency_us_per_packet": round(ml_latency_us + heur_latency_us, 2),
                    "throughput_packets_per_sec": int(min(ml_throughput, heur_throughput)),
                    **hybrid_metrics,
                },
            },
            "feature_importances": clf.get_feature_importances(),
        }

    @staticmethod
    def _calculate_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
        tp = int(np.sum((y_true == 1) & (y_pred == 1)))
        tn = int(np.sum((y_true == 0) & (y_pred == 0)))
        fp = int(np.sum((y_true == 0) & (y_pred == 1)))
        fn = int(np.sum((y_true == 1) & (y_pred == 0)))

        total = len(y_true)
        accuracy = round((tp + tn) / max(total, 1), 4)
        precision = round(tp / max(tp + fp, 1), 4)
        recall = round(tp / max(tp + fn, 1), 4)
        f1 = round(2 * (precision * recall) / max(precision + recall, 1e-6), 4)
        fpr = round(fp / max(fp + tn, 1), 4)

        return {
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "false_positive_rate": fpr,
            "confusion_matrix": {
                "true_positives": tp,
                "true_negatives": tn,
                "false_positives": fp,
                "false_negatives": fn,
            },
        }
