"""
classifier.py — Random Forest Classifier and Decision Tree ensemble for PCAP threat detection.

Pure NumPy implementation providing robust, deterministic training, inference,
feature importance tracking, and model serialization.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np

from pcap_ai_parser.ml.dataset import LABEL_NAMES, generate_synthetic_dataset
from pcap_ai_parser.ml.feature_extractor import FEATURE_NAMES


class DecisionNode:
    """A single decision node or leaf in a decision tree."""

    def __init__(
        self,
        feature: int | None = None,
        threshold: float | None = None,
        left: DecisionNode | None = None,
        right: DecisionNode | None = None,
        *,
        value: dict[int, float] | None = None,
        n_samples: int = 0,
        impurity: float = 0.0,
    ):
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right
        self.value = value or {}
        self.n_samples = n_samples
        self.impurity = impurity

    @property
    def is_leaf(self) -> bool:
        return self.value is not None and len(self.value) > 0 and self.feature is None

    def to_dict(self) -> dict[str, Any]:
        if self.is_leaf:
            return {"is_leaf": True, "value": {str(k): float(v) for k, v in self.value.items()}}
        return {
            "is_leaf": False,
            "feature": int(self.feature) if self.feature is not None else None,
            "threshold": float(self.threshold) if self.threshold is not None else None,
            "left": self.left.to_dict() if self.left else None,
            "right": self.right.to_dict() if self.right else None,
            "n_samples": int(self.n_samples),
            "impurity": float(self.impurity),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DecisionNode:
        if data.get("is_leaf"):
            val = {int(k): v for k, v in data["value"].items()}
            return cls(value=val)
        node = cls(
            feature=data.get("feature"),
            threshold=data.get("threshold"),
            n_samples=data.get("n_samples", 0),
            impurity=data.get("impurity", 0.0),
        )
        if data.get("left"):
            node.left = cls.from_dict(data["left"])
        if data.get("right"):
            node.right = cls.from_dict(data["right"])
        return node


class DecisionTreeClassifier:
    """Binary decision tree using Gini impurity criterion."""

    def __init__(
        self,
        max_depth: int = 7,
        min_samples_split: int = 4,
        max_features: int | None = None,
        random_state: int | None = None,
    ):
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self.random_state = random_state
        self.root: DecisionNode | None = None
        self.n_classes: int = 5
        self.feature_importances_ = np.zeros(len(FEATURE_NAMES), dtype=np.float64)

    def fit(self, X: np.ndarray, y: np.ndarray) -> DecisionTreeClassifier:
        if self.random_state is not None:
            np.random.seed(self.random_state)
        self.n_classes = len(np.unique(y)) if len(y) > 0 else 5
        self.feature_importances_ = np.zeros(X.shape[1], dtype=np.float64)
        self.root = self._grow_tree(X, y, depth=0)
        total_imp = np.sum(self.feature_importances_)
        if total_imp > 0:
            self.feature_importances_ /= total_imp
        return self

    def _gini(self, y: np.ndarray) -> float:
        if len(y) == 0:
            return 0.0
        counts = np.bincount(y, minlength=self.n_classes)
        probs = counts / len(y)
        return 1.0 - float(np.sum(probs**2))

    def _grow_tree(self, X: np.ndarray, y: np.ndarray, depth: int) -> DecisionNode:
        n_samples, n_features = X.shape
        n_labels = len(np.unique(y))

        # Check stopping criteria
        if depth >= self.max_depth or n_labels <= 1 or n_samples < self.min_samples_split:
            counts = np.bincount(y, minlength=self.n_classes)
            probs = {cls_idx: float(cnt / n_samples) for cls_idx, cnt in enumerate(counts) if cnt > 0}
            return DecisionNode(value=probs, n_samples=n_samples, impurity=self._gini(y))

        # Subsample features
        feat_indices = np.arange(n_features)
        if self.max_features and self.max_features < n_features:
            feat_indices = np.random.choice(n_features, self.max_features, replace=False)

        best_feat, best_thresh, best_gain = None, None, -1.0
        current_gini = self._gini(y)

        for feat in feat_indices:
            values = X[:, feat]
            thresholds = np.unique(values)
            if len(thresholds) > 15:
                # Approximate split percentiles for high speed
                thresholds = np.percentile(thresholds, np.linspace(10, 90, 10))

            for thresh in thresholds:
                left_mask = values <= thresh
                right_mask = ~left_mask
                if not np.any(left_mask) or not np.any(right_mask):
                    continue

                gini_left = self._gini(y[left_mask])
                gini_right = self._gini(y[right_mask])
                p_left = np.sum(left_mask) / n_samples
                p_right = 1.0 - p_left

                gain = current_gini - (p_left * gini_left + p_right * gini_right)
                if gain > best_gain:
                    best_gain = gain
                    best_feat = feat
                    best_thresh = thresh

        if best_gain <= 1e-7 or best_feat is None:
            counts = np.bincount(y, minlength=self.n_classes)
            probs = {cls_idx: float(cnt / n_samples) for cls_idx, cnt in enumerate(counts) if cnt > 0}
            return DecisionNode(value=probs, n_samples=n_samples, impurity=current_gini)

        # Record feature importance gain
        self.feature_importances_[best_feat] += best_gain * (n_samples / max(n_samples, 1))

        left_mask = X[:, best_feat] <= best_thresh
        left_child = self._grow_tree(X[left_mask], y[left_mask], depth + 1)
        right_child = self._grow_tree(X[~left_mask], y[~left_mask], depth + 1)

        return DecisionNode(
            feature=best_feat,
            threshold=float(best_thresh),
            left=left_child,
            right=right_child,
            n_samples=n_samples,
            impurity=current_gini,
        )

    def predict_one_proba(self, x: np.ndarray) -> np.ndarray:
        node = self.root
        while node and not node.is_leaf:
            if x[node.feature] <= node.threshold:
                node = node.left
            else:
                node = node.right

        probs = np.zeros(self.n_classes, dtype=np.float32)
        if node and node.value:
            for cls_idx, p in node.value.items():
                if cls_idx < self.n_classes:
                    probs[cls_idx] = p
        return probs


class RandomForestThreatClassifier:
    """
    Ensemble Random Forest Classifier for forensic threat detection.
    """

    def __init__(
        self,
        n_estimators: int = 15,
        max_depth: int = 8,
        min_samples_split: int = 4,
        random_state: int = 42,
    ):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.random_state = random_state
        self.trees: list[DecisionTreeClassifier] = []
        self.n_classes: int = 5
        self.feature_importances_: np.ndarray = np.zeros(len(FEATURE_NAMES), dtype=np.float64)

    def fit(self, X: np.ndarray, y: np.ndarray) -> RandomForestThreatClassifier:
        np.random.seed(self.random_state)
        n_samples, n_features = X.shape
        self.n_classes = len(np.unique(y)) if len(y) > 0 else 5
        max_feat = max(1, int(np.sqrt(n_features)))

        self.trees = []
        accum_importances = np.zeros(n_features, dtype=np.float64)

        for i in range(self.n_estimators):
            # Bootstrap sample
            boot_idx = np.random.choice(n_samples, n_samples, replace=True)
            X_boot, y_boot = X[boot_idx], y[boot_idx]

            tree = DecisionTreeClassifier(
                max_depth=self.max_depth,
                min_samples_split=self.min_samples_split,
                max_features=max_feat,
                random_state=self.random_state + i,
            )
            tree.fit(X_boot, y_boot)
            self.trees.append(tree)
            accum_importances += tree.feature_importances_

        if self.n_estimators > 0 and np.sum(accum_importances) > 0:
            self.feature_importances_ = accum_importances / np.sum(accum_importances)

        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if not self.trees:
            raise RuntimeError("Model is not trained yet.")
        if X.ndim == 1:
            X = X.reshape(1, -1)

        n_samples = X.shape[0]
        ensemble_probs = np.zeros((n_samples, self.n_classes), dtype=np.float32)

        for tree in self.trees:
            for i in range(n_samples):
                ensemble_probs[i] += tree.predict_one_proba(X[i])

        ensemble_probs /= len(self.trees)
        return ensemble_probs

    def predict(self, X: np.ndarray) -> np.ndarray:
        probs = self.predict_proba(X)
        return np.argmax(probs, axis=1)

    def predict_packet(self, feature_vector: np.ndarray) -> dict[str, Any]:
        """Classify a single packet feature vector."""
        probs = self.predict_proba(feature_vector)[0]
        pred_class = int(np.argmax(probs))
        confidence = float(probs[pred_class])
        is_malicious = bool(pred_class > 0)

        # Scale threat score from ML perspective (0-100)
        # Class 0 (Benign) = 0-15; Class 1, 2, 4 = 75-100; Class 3 = 60-85
        if pred_class == 0:
            threat_score_ml = int(confidence * 5)
        elif pred_class in (1, 2, 4):
            threat_score_ml = int(75 + confidence * 25)
        else:  # Class 3: Credential exposure
            threat_score_ml = int(60 + confidence * 30)

        return {
            "is_malicious": is_malicious,
            "predicted_class_id": pred_class,
            "predicted_class_name": LABEL_NAMES.get(pred_class, "UNKNOWN"),
            "confidence": round(confidence, 4),
            "threat_score_ml": min(100, max(0, threat_score_ml)),
            "probabilities": {LABEL_NAMES.get(idx, str(idx)): round(float(p), 4) for idx, p in enumerate(probs)},
        }

    def get_feature_importances(self) -> dict[str, float]:
        """Return mapping of feature names to relative importance weights."""
        return {
            name: round(float(self.feature_importances_[idx]), 4)
            for idx, name in enumerate(FEATURE_NAMES)
        }

    def save_model(self, file_path: str | Path) -> None:
        """Serialize trained forest to JSON."""
        path = Path(file_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "n_classes": self.n_classes,
            "feature_importances": self.feature_importances_.tolist(),
            "trees": [t.root.to_dict() if t.root else None for t in self.trees],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    @classmethod
    def load_model(cls, file_path: str | Path) -> RandomForestThreatClassifier:
        """Load trained forest from JSON."""
        path = Path(file_path)
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        clf = cls(n_estimators=data["n_estimators"], max_depth=data["max_depth"])
        clf.n_classes = data.get("n_classes", 5)
        clf.feature_importances_ = np.array(data["feature_importances"], dtype=np.float64)

        clf.trees = []
        for tree_data in data["trees"]:
            tree = DecisionTreeClassifier(max_depth=clf.max_depth)
            if tree_data:
                tree.root = DecisionNode.from_dict(tree_data)
                tree.n_classes = clf.n_classes
            clf.trees.append(tree)

        return clf


# Global singleton cache for default trained model
_DEFAULT_MODEL: RandomForestThreatClassifier | None = None


def get_default_model() -> RandomForestThreatClassifier:
    """Returns initialized and pre-trained Random Forest model."""
    global _DEFAULT_MODEL
    if _DEFAULT_MODEL is not None:
        return _DEFAULT_MODEL

    model_path = Path(__file__).resolve().parent.parent / "models" / "random_forest_threat_model.json"
    if model_path.exists():
        try:
            _DEFAULT_MODEL = RandomForestThreatClassifier.load_model(model_path)
            return _DEFAULT_MODEL
        except Exception:
            pass

    # Self-train on synthetic dataset if file doesn't exist yet
    X, y, _ = generate_synthetic_dataset(n_samples_per_class=100, random_seed=42)
    clf = RandomForestThreatClassifier(n_estimators=12, max_depth=7, random_state=42)
    clf.fit(X, y)
    try:
        clf.save_model(model_path)
    except Exception:
        pass

    _DEFAULT_MODEL = clf
    return _DEFAULT_MODEL
