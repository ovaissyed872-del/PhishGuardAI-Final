"""
Train URL-inference-compatible models on the PhiUSIIL dataset.

Dataset: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
License: CC BY 4.0.

PhiUSIIL target semantics:
- label 1 = legitimate
- label 0 = phishing

Training converts the target to phishing=1, legitimate=0.
"""
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.feature_extractor import (
    INFERENCE_FEATURE_NAMES,
    extract_features,
    inference_feature_vector,
)

DATASET = ROOT / "datasets" / "PhiUSIIL_Phishing_URL_Dataset.csv"
MODEL_DIR = ROOT / "models"


def validated_url(url: str) -> dict | None:
    try:
        parts = urlsplit(str(url).strip())
        scheme = parts.scheme.lower()
        hostname = parts.hostname.lower().rstrip(".") if parts.hostname else ""
        if scheme not in {"http", "https"} or not hostname:
            return None
        extracted = tldextract.extract(hostname)
        if not extracted.domain or not extracted.suffix:
            return None
        return {
            "original": str(url).strip(),
            "sanitized": str(url).strip(),
            "scheme": scheme,
            "hostname": hostname,
            "registered_domain": f"{extracted.domain}.{extracted.suffix}",
            "domain": extracted.domain,
            "suffix": extracted.suffix,
            "subdomain": extracted.subdomain,
            "port": parts.port,
            "path": parts.path,
            "query": parts.query,
        }
    except Exception:
        return None


def equal_width_ece(y_true, probabilities, bins: int = 10) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    ece = 0.0
    for lower, upper in zip(edges[:-1], edges[1:]):
        mask = (probabilities >= lower) & (probabilities < upper)
        if mask.any():
            ece += float(mask.mean()) * abs(
                float(y_true[mask].mean()) - float(probabilities[mask].mean())
            )
    return float(ece)


def fit_platt_calibrator(raw_probabilities, y_true):
    epsilon = 1e-6
    clipped = np.clip(raw_probabilities, epsilon, 1 - epsilon)
    logits = np.log(clipped / (1 - clipped)).reshape(-1, 1)
    calibrator = LogisticRegression(max_iter=1000)
    calibrator.fit(logits, y_true)
    return calibrator


def apply_platt(calibrator, raw_probabilities):
    epsilon = 1e-6
    clipped = np.clip(raw_probabilities, epsilon, 1 - epsilon)
    logits = np.log(clipped / (1 - clipped)).reshape(-1, 1)
    return calibrator.predict_proba(logits)[:, 1]


def calculate_metrics(y_true, probabilities, threshold: float = 0.5):
    predictions = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "precision": float(precision_score(y_true, predictions, zero_division=0)),
        "phishing_recall": float(recall_score(y_true, predictions, pos_label=1, zero_division=0)),
        "legitimate_recall": float(recall_score(y_true, predictions, pos_label=0, zero_division=0)),
        "recall": float(recall_score(y_true, predictions, zero_division=0)),
        "f1": float(f1_score(y_true, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "brier_score": float(brier_score_loss(y_true, probabilities)),
        "expected_calibration_error": equal_width_ece(y_true, probabilities),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def main():
    if not DATASET.exists():
        raise SystemExit(f"Dataset not found at {DATASET}")

    frame = pd.read_csv(DATASET)
    missing_columns = {"URL", "Domain", "label"} - set(frame.columns)
    if missing_columns:
        raise SystemExit(f"Missing required dataset columns: {sorted(missing_columns)}")

    raw_rows = len(frame)
    raw_duplicates = int(frame.duplicated(subset=["URL"]).sum())
    frame = frame.drop_duplicates(subset=["URL"], keep="first")
    frame = frame.dropna(subset=["URL", "Domain", "label"])
    frame["label"] = pd.to_numeric(frame["label"], errors="coerce")
    frame = frame.dropna(subset=["label"])

    # PhiUSIIL label 1 is legitimate. Convert to positive=phishing.
    frame["phishing"] = (frame["label"].astype(int) == 0).astype(int)

    feature_rows = []
    labels = []
    groups = []
    skipped_urls = 0
    for row in frame.itertuples(index=False):
        validated = validated_url(row.URL)
        if validated is None:
            skipped_urls += 1
            continue
        features = extract_features(validated)
        feature_rows.append(inference_feature_vector(features))
        labels.append(int(row.phishing))
        groups.append(validated["registered_domain"])

    x = np.asarray(feature_rows, dtype=float)
    y = np.asarray(labels, dtype=int)
    groups_array = np.asarray(groups)

    if len(np.unique(y)) != 2:
        raise SystemExit("Training requires both phishing and legitimate classes.")

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    train_val_idx, test_idx = next(splitter.split(x, y, groups=groups_array))
    train_val_x = x[train_val_idx]
    train_val_y = y[train_val_idx]
    train_val_groups = groups_array[train_val_idx]
    test_x = x[test_idx]
    test_y = y[test_idx]
    test_domains = set(groups_array[test_idx])

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    train_idx, val_idx = next(splitter.split(
        train_val_x,
        train_val_y,
        groups=train_val_groups,
    ))
    train_x = train_val_x[train_idx]
    train_y = train_val_y[train_idx]
    val_x = train_val_x[val_idx]
    val_y = train_val_y[val_idx]

    models = {
        "logistic_regression": Pipeline([
            ("scale", StandardScaler()),
            ("model", LogisticRegression(
                max_iter=1500,
                class_weight="balanced",
                random_state=42,
            )),
        ]),
        "random_forest": Pipeline([
            ("scale", "passthrough"),
            ("model", RandomForestClassifier(
                n_estimators=300,
                max_depth=18,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
                n_jobs=-1,
            )),
        ]),
        "xgboost": Pipeline([
            ("scale", "passthrough"),
            ("model", XGBClassifier(
                n_estimators=400,
                max_depth=5,
                learning_rate=0.05,
                subsample=0.9,
                colsample_bytree=0.9,
                min_child_weight=3,
                reg_lambda=2.0,
                eval_metric="logloss",
                random_state=42,
                n_jobs=-1,
            )),
        ]),
    }

    validation_results = {}
    fitted_models = {}
    for name, model in models.items():
        model.fit(train_x, train_y)
        raw_validation = model.predict_proba(val_x)[:, list(model.classes_).index(1)]
        calibrated = fit_platt_calibrator(raw_validation, val_y)
        calibrated_validation = apply_platt(calibrated, raw_validation)
        validation_results[name] = calculate_metrics(val_y, calibrated_validation)
        validation_results[name]["raw_brier_score"] = float(
            brier_score_loss(val_y, raw_validation)
        )
        fitted_models[name] = (model, calibrated)

    # Selection prioritizes phishing recall, then F1, then lower false-positive rate.
    best_name = max(
        validation_results,
        key=lambda name: (
            validation_results[name]["phishing_recall"],
            validation_results[name]["f1"],
            -validation_results[name]["false_positive_rate"],
        ),
    )
    best_model, _ = fitted_models[best_name]

    best_model.fit(
        np.vstack((train_x, val_x)),
        np.concatenate((train_y, val_y)),
    )
    raw_test = best_model.predict_proba(test_x)[:, list(best_model.classes_).index(1)]

    _, final_calibrator = fitted_models[best_name]
    calibrated_test = apply_platt(final_calibrator, raw_test)
    test_metrics = calculate_metrics(test_y, calibrated_test)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, MODEL_DIR / "phishing_model.joblib")
    preprocessing = {
        "feature_names": list(INFERENCE_FEATURE_NAMES),
        "model_version": f"phiusiil-{best_name}-phishing-1.0",
        "target_semantics": "class 1 = phishing, class 0 = legitimate",
        "dataset_label_semantics": "PhiUSIIL label 1 = legitimate; label 0 = phishing",
        "probability_column": "calibrated positive=phishing",
        "calibrator": final_calibrator,
    }
    joblib.dump(preprocessing, MODEL_DIR / "phishing_preprocessing.joblib")

    report = {
        "dataset": {
            "source": "UCI Machine Learning Repository - PhiUSIIL Phishing URL Dataset",
            "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
            "license": "CC BY 4.0",
            "raw_rows": raw_rows,
            "usable_rows": int(len(x)),
            "duplicates_removed_by_url": raw_duplicates,
            "skipped_unparseable_rows": skipped_urls,
            "missing_values_in_key_columns": int(frame[["URL", "Domain", "label"]].isna().sum().sum()),
            "class_mapping": "dataset label 1 legitimate; dataset label 0 phishing",
            "model_positive_class": "phishing",
        },
        "feature_names": list(INFERENCE_FEATURE_NAMES),
        "split": {
            "method": "registered-domain-separated GroupShuffleSplit",
            "train_rows": int(len(train_x)),
            "validation_rows": int(len(val_x)),
            "test_rows": int(len(test_x)),
            "test_domains": int(len(test_domains)),
        },
        "validation_metrics": validation_results,
        "test_metrics": test_metrics,
        "selected_model": best_name,
        "model_version": preprocessing["model_version"],
        "probability_threshold": 0.5,
        "model_file": str(MODEL_DIR / "phishing_model.joblib"),
        "preprocessing_file": str(MODEL_DIR / "phishing_preprocessing.joblib"),
    }
    (MODEL_DIR / "model_metadata.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    (ROOT / "reports").mkdir(parents=True, exist_ok=True)
    (ROOT / "reports" / "model_evaluation.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
