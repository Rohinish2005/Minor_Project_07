"""
test_ml_pipeline.py — Unit tests for Random Forest ML classifier, feature extractor, and SHAP explainer.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
import numpy as np

from pcap_ai_parser.ml import (
    FeatureExtractor,
    ModelEvaluator,
    RandomForestThreatClassifier,
    ThreatExplainer,
    generate_synthetic_dataset,
    train_test_split,
)
from pcap_ai_parser.models.packet import PacketRecord


def test_feature_extractor_shape_and_names():
    names = FeatureExtractor.get_feature_names()
    assert len(names) == 16
    assert "entropy" in names
    assert "suspicious_token_count" in names

    rec = PacketRecord(
        packet_number=1,
        timestamp=1700000000.0,
        wire_length=128,
        src_ip="10.0.0.99",
        dst_ip="192.168.1.10",
        src_port=4444,
        dst_port=80,
        transport_proto="TCP",
        payload=b"SELECT * FROM users WHERE id=1' OR '1'='1",
    )
    feat = FeatureExtractor.extract_features(rec, decoded_texts=["SELECT * FROM users"], ioc_count=1)
    assert feat.shape == (16,)
    assert feat[9] == 1.0  # port_risk_flag for 4444
    assert feat[14] >= 1.0  # suspicious_token_count


def test_synthetic_dataset_generation():
    X, y, names = generate_synthetic_dataset(n_samples_per_class=20, random_seed=42)
    assert X.shape == (100, 16)
    assert y.shape == (100,)
    assert set(np.unique(y)) == {0, 1, 2, 3, 4}

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_ratio=0.3, random_seed=42)
    assert len(X_train) == 70
    assert len(X_test) == 30


def test_random_forest_fit_predict_save_load():
    X, y, _ = generate_synthetic_dataset(n_samples_per_class=25, random_seed=42)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_ratio=0.25, random_seed=42)

    clf = RandomForestThreatClassifier(n_estimators=8, max_depth=6, random_state=42)
    clf.fit(X_train, y_train)

    probs = clf.predict_proba(X_test)
    assert probs.shape == (len(X_test), 5)
    # Check probabilities sum to approx 1
    assert np.allclose(np.sum(probs, axis=1), 1.0, atol=1e-3)

    preds = clf.predict(X_test)
    accuracy = float(np.mean(preds == y_test))
    assert accuracy >= 0.85

    # Test single packet prediction
    pkt_result = clf.predict_packet(X_test[0])
    assert "is_malicious" in pkt_result
    assert "predicted_class_name" in pkt_result
    assert 0 <= pkt_result["threat_score_ml"] <= 100

    # Save and reload
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        clf.save_model(tmp_path)
        loaded_clf = RandomForestThreatClassifier.load_model(tmp_path)
        loaded_preds = loaded_clf.predict(X_test)
        assert np.array_equal(preds, loaded_preds)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def test_threat_explainer():
    X, y, _ = generate_synthetic_dataset(n_samples_per_class=20, random_seed=42)
    clf = RandomForestThreatClassifier(n_estimators=5, max_depth=5, random_state=42)
    clf.fit(X, y)

    explainer = ThreatExplainer(clf)
    explanation = explainer.explain_packet(X[10], top_k=4)

    assert "predicted_class" in explanation
    assert "top_features" in explanation
    assert len(explanation["top_features"]) <= 4
    assert len(explanation["human_readable_rationales"]) >= 1


def test_model_evaluator_benchmark():
    results = ModelEvaluator.evaluate_all(test_samples_per_class=25)
    assert "models" in results
    assert "heuristic_baseline" in results["models"]
    assert "random_forest_ml" in results["models"]
    assert "hybrid_ensemble" in results["models"]

    rf = results["models"]["random_forest_ml"]
    assert rf["accuracy"] >= 0.80
    assert rf["f1_score"] >= 0.80
    assert rf["latency_us_per_packet"] > 0
