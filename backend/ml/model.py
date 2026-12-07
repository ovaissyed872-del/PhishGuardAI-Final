from contextlib import contextmanager
import hashlib
import json
import math
from pathlib import Path
from typing import BinaryIO, Iterator


MODEL_TARGET_SEMANTICS = "class 1 = phishing, class 0 = legitimate"
CALIBRATOR_PROBABILITY_SEMANTICS = "calibrated positive=phishing"
TRUSTED_ARTIFACT_SHA256 = {
    "phishing_model.joblib": "a0992dcb99b5b093655767034f131ddfdf2d48e6ee1511e3a142a3a8472bfc86",
    "phishing_preprocessing.joblib": "2c7ecf1ff8144cc7385a638e2d94cd771cffe33404a4432e2dc6198f94296910",
    "model_metadata.json": "db7fa4bc6b876687777791ed40fdfde10009cb1f95bb8d4e8456d62863195f79",
}


@contextmanager
def _open_verified_artifacts(paths: list[Path]) -> Iterator[dict[str, BinaryIO]]:
    opened: dict[str, BinaryIO] = {}
    try:
        for path in paths:
            expected = TRUSTED_ARTIFACT_SHA256.get(path.name)
            if expected is None:
                raise ValueError(f"No trusted checksum is configured for {path.name}.")
            artifact = path.open("rb")
            opened[path.name] = artifact
            digest = hashlib.sha256()
            for block in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(block)
            if digest.hexdigest() != expected:
                raise ValueError(f"Trusted checksum verification failed for {path.name}.")
            artifact.seek(0)
        yield opened
    finally:
        for artifact in opened.values():
            artifact.close()


def _verify_trusted_artifacts(paths: list[Path]) -> None:
    with _open_verified_artifacts(paths):
        pass


def _validate_binary_classes(estimator, name: str) -> list:
    classes = list(getattr(estimator, "classes_", []))
    if len(classes) != 2 or set(classes) != {0, 1}:
        raise ValueError(f"{name} must expose binary classes 0 (legitimate) and 1 (phishing).")
    return classes


def _positive_probability(estimator, vector, positive_class: int = 1) -> float:
    classes = _validate_binary_classes(estimator, "Probability estimator")
    return _probability_from_values(classes, estimator.predict_proba(vector)[0], positive_class)


def _probability_from_values(classes: list, class_probabilities, positive_class: int = 1) -> float:
    class_index = classes.index(positive_class)
    if len(class_probabilities) != len(classes):
        raise ValueError("Probability output does not match estimator classes.")
    probability = float(class_probabilities[class_index])
    if not math.isfinite(probability) or not 0 <= probability <= 1:
        raise ValueError("Probability output is outside the [0, 1] range.")
    return probability


class MLService:
    def __init__(self, model_dir: Path):
        self.model_dir = model_dir
        self.model = None
        self.metadata = None
        self.load_error = None
        model_path = model_dir / "phishing_model.joblib"
        metadata_path = model_dir / "model_metadata.json"
        preprocessing_path = model_dir / "phishing_preprocessing.joblib"
        self.preprocessing = None
        if not model_path.exists():
            self.load_error = "Trained model artifact is missing."
            return

        try:
            import joblib
            from backend.services.feature_extractor import INFERENCE_FEATURE_NAMES

            if not preprocessing_path.exists():
                raise ValueError("Model feature schema artifact is missing.")
            paths = [model_path, preprocessing_path]
            if metadata_path.exists():
                paths.append(metadata_path)
            with _open_verified_artifacts(paths) as artifacts:
                preprocessing = joblib.load(artifacts[preprocessing_path.name])
                if not isinstance(preprocessing, dict):
                    raise ValueError("Model feature schema artifact is invalid.")
                artifact_features = preprocessing.get("feature_names")
                runtime_features = list(INFERENCE_FEATURE_NAMES)
                if artifact_features != runtime_features:
                    raise ValueError("Model feature names or ordering do not match runtime schema.")
                if preprocessing.get("target_semantics") != MODEL_TARGET_SEMANTICS:
                    raise ValueError("Model target semantics do not identify class 1 as phishing.")

                model = joblib.load(artifacts[model_path.name])
                estimator = model.named_steps.get("model", model) if hasattr(model, "named_steps") else model
                if getattr(estimator, "n_features_in_", None) != len(runtime_features):
                    raise ValueError("Model feature count does not match runtime schema.")
                _validate_binary_classes(estimator, "Model")
                calibrator = preprocessing.get("calibrator")
                if calibrator is not None:
                    if preprocessing.get("probability_column") != CALIBRATOR_PROBABILITY_SEMANTICS:
                        raise ValueError("Calibrator probability semantics are not declared as phishing-positive.")
                    _validate_binary_classes(calibrator, "Calibrator")

                self.preprocessing = preprocessing
                self.model = model
                if metadata_path.exists():
                    self.metadata = json.loads(artifacts[metadata_path.name].read().decode("utf-8"))
        except Exception as exc:
            self.model = None
            self.preprocessing = None
            self.metadata = None
            self.load_error = f"Model unavailable: {type(exc).__name__}: {exc}"

    def predict(self, features: dict) -> dict:
        if self.model is None:
            return {
                "available": False,
                "status": "unavailable",
                "prediction": None,
                "phishing_probability": None,
                "model_version": "unavailable",
                "calibration": {
                    "available": False,
                    "independently_validated": False,
                    "note": "Calibration is unavailable because the trained model or its feature schema could not be loaded.",
                },
                "note": (
                    "The trained model artifact failed integrity or schema validation; no machine-learning prediction is used."
                    if self.load_error
                    else "No trained model is installed. This result does not use machine-learning prediction."
                ),
            }
        from backend.services.feature_extractor import inference_feature_vector
        try:
            vector = [inference_feature_vector(features)]
            classes = list(self.model.classes_)
            class_probabilities = self.model.predict_proba(vector)[0]
            raw_probability = _probability_from_values(classes, class_probabilities)
            calibrator = None
            if self.preprocessing and isinstance(self.preprocessing, dict):
                calibrator = self.preprocessing.get("calibrator")
            if calibrator is not None:
                import numpy as np
                epsilon = 1e-6
                clipped = float(np.clip(raw_probability, epsilon, 1 - epsilon))
                logit = float(np.log(clipped / (1 - clipped)))
                probability = _positive_probability(calibrator, [[logit]])
            else:
                probability = raw_probability
            prediction = "phishing" if probability >= 0.5 else "legitimate"
            raw_class_probabilities = {
                str(label): float(value)
                for label, value in zip(classes, class_probabilities)
            }
            calibrated_class_probabilities = {
                "0": round(1.0 - probability, 4),
                "1": round(probability, 4),
            }
            return {
                "available": True,
                "status": "completed",
                "prediction": prediction,
                "phishing_probability": round(probability, 4),
                "raw_phishing_probability": round(raw_probability, 4),
                "class_probabilities": calibrated_class_probabilities,
                "raw_class_probabilities": raw_class_probabilities,
                "model_version": (self.metadata or {}).get("model_version", "installed-model"),
                "calibration": {
                    "available": calibrator is not None,
                    "independently_validated": False,
                    "note": (
                        "A calibrator is installed, but calibration has not been independently validated for the deployed model."
                        if calibrator is not None
                        else "No probability calibrator is installed; phishing probability is uncalibrated."
                    ),
                },
                "probability_note": "Estimated model probability, not a guarantee or independently validated confidence measure.",
                "note": "Prediction from the locally installed trained model.",
            }
        except Exception as exc:
            return {
                "available": False,
                "status": "failed",
                "prediction": None,
                "phishing_probability": None,
                "model_version": "unavailable",
                "calibration": {
                    "available": False,
                    "independently_validated": False,
                    "note": "Calibration could not be reported because model prediction failed.",
                },
                "note": f"Model prediction failed: {type(exc).__name__}",
            }

    def explain(self, features: dict) -> dict:
        if self.model is None:
            return {
                "available": False,
                "status": "unavailable",
                "contributions": [],
                "note": "SHAP explanation unavailable because no trained model is loaded.",
            }
        from backend.services.feature_extractor import INFERENCE_FEATURE_NAMES, inference_feature_vector
        try:
            import numpy as np
            vector = np.asarray([inference_feature_vector(features)], dtype=float)
            import shap
            pipeline_model = self.model.named_steps.get("model", self.model)
            if hasattr(pipeline_model, "get_booster"):
                explainer = shap.TreeExplainer(pipeline_model)
                values = explainer.shap_values(vector)
                raw = values[0]
            elif hasattr(pipeline_model, "coef_"):
                explainer = shap.Explainer(pipeline_model, vector)
                values = explainer(vector)
                raw = values.values[0]
            elif hasattr(pipeline_model, "feature_importances_"):
                explainer = shap.TreeExplainer(pipeline_model)
                values = explainer.shap_values(vector)
                if isinstance(values, list):
                    raw = np.asarray(values[-1][0])
                elif np.asarray(values).ndim == 3:
                    raw = np.asarray(values)[0, :, 1]
                else:
                    raw = np.asarray(values)[0]
            else:
                explainer = shap.Explainer(pipeline_model, vector)
                values = explainer(vector)
                raw = values.values[0]
            if getattr(raw, "ndim", 1) > 1:
                raw = raw[:, 1] if raw.shape[1] > 1 else raw[:, 0]
            contributions = [
                {
                    "feature": name,
                    "contribution": round(float(value), 6),
                }
                for name, value in sorted(
                    zip(INFERENCE_FEATURE_NAMES, raw),
                    key=lambda item: abs(item[1]),
                    reverse=True,
                )
            ]
            return {
                "available": True,
                "status": "completed",
                "contributions": contributions,
                "note": "SHAP values computed from the installed trained model.",
            }
        except Exception as exc:
            import traceback
            return {
                "available": False,
                "status": "failed",
                "contributions": [],
                "note": f"SHAP explanation unavailable: {type(exc).__name__}: {traceback.format_exc(limit=1).strip()}",
            }
