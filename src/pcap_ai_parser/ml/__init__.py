"""
Machine Learning package — Random Forest classification, feature engineering, and explainable AI.
"""

from pcap_ai_parser.ml.classifier import (
    RandomForestThreatClassifier,
    get_default_model,
)
from pcap_ai_parser.ml.dataset import (
    CLASS_TO_LABEL,
    LABEL_NAMES,
    generate_synthetic_dataset,
    train_test_split,
)
from pcap_ai_parser.ml.evaluator import ModelEvaluator
from pcap_ai_parser.ml.explainer import ThreatExplainer
from pcap_ai_parser.ml.feature_extractor import FEATURE_NAMES, FeatureExtractor

__all__ = [
    "CLASS_TO_LABEL",
    "FEATURE_NAMES",
    "FeatureExtractor",
    "LABEL_NAMES",
    "ModelEvaluator",
    "RandomForestThreatClassifier",
    "ThreatExplainer",
    "generate_synthetic_dataset",
    "get_default_model",
    "train_test_split",
]
