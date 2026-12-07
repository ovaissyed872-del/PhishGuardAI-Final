import asyncio
import socket
import ssl

import pytest

from backend.ml.model import MLService
from backend.security.url_validator import validate_url
from backend.services.feature_extractor import INFERENCE_FEATURE_NAMES, extract_features, inference_feature_vector
from backend.services import intelligence
from backend.services.risk_engine import calculate_risk


class FakeModel:
    classes_ = (1, 0)

    def predict_proba(self, _vector):
        return [[0.8, 0.2]]


class ReversedClassCalibrator:
    classes_ = (1, 0)

    def predict_proba(self, _logit):
        return [[0.9, 0.1]]


def new_service(calibrator=None):
    service = MLService.__new__(MLService)
    service.model = FakeModel()
    service.metadata = {"model_version": "test-only"}
    service.preprocessing = {"calibrator": calibrator} if calibrator else {}
    service.load_error = None
    return service


def simple_features():
    return {name: 0.0 for name in INFERENCE_FEATURE_NAMES}


def test_inference_vector_has_exact_saved_schema_order():
    features = {name: float(index) for index, name in enumerate(INFERENCE_FEATURE_NAMES)}
    assert inference_feature_vector(features) == [float(i) for i in range(len(INFERENCE_FEATURE_NAMES))]


def test_calibrated_probability_uses_class_label_not_column_position():
    result = new_service(ReversedClassCalibrator()).predict(simple_features())

    assert result["status"] == "completed"
    assert result["prediction"] == "phishing"
    assert result["raw_phishing_probability"] == 0.8
    assert result["phishing_probability"] == 0.9
    assert result["raw_class_probabilities"] == {"1": 0.8, "0": 0.2}
    assert result["class_probabilities"] == {"0": 0.1, "1": 0.9}


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_feature_fails_closed(value):
    features = simple_features()
    features["url_entropy"] = value
    result = new_service().predict(features)

    assert result["available"] is False
    assert result["status"] == "failed"
    assert result["phishing_probability"] is None


def test_unavailable_and_no_match_threat_evidence_do_not_reduce_risk():
    validated = validate_url("https://example.com/")
    features = extract_features(validated)
    domain = {
        "dns": {"status": "completed"},
        "rdap": {"status": "failed"},
        "certificate": {"status": "completed", "valid": True},
    }
    ml = {"available": True, "status": "completed", "phishing_probability": 0.01, "model_version": "test"}
    brand = {"status": "no_match", "impersonation_candidates": []}

    baseline = calculate_risk(validated, features, domain, ml, brand, {"status": "unavailable", "result": None, "providers": []})
    no_match = calculate_risk(validated, features, domain, ml, brand, {
        "status": "completed",
        "result": "NO_MATCH",
        "note": "No-match does not establish legitimacy.",
        "providers": [{"provider": "Test", "lookup_status": "NO_MATCH", "verdict": "NO_MATCH"}],
    })

    assert no_match["risk_score"] == baseline["risk_score"]
    assert no_match["verdict"] == baseline["verdict"]
    assert no_match["detection_coverage"]["components"]["threat_intelligence"]["result"] == "NO_MATCH"
    assert "does not establish legitimacy" in no_match["detection_coverage"]["components"]["threat_intelligence"]["note"]


def test_unavailable_provider_cannot_supply_positive_or_negative_evidence():
    validated = validate_url("https://example.com/")
    features = extract_features(validated)
    arguments = (
        validated,
        features,
        {"dns": {"status": "failed"}, "rdap": {"status": "failed"}, "certificate": {"status": "failed"}},
        {"available": False, "phishing_probability": None},
        {"impersonation_candidates": []},
    )
    inconsistent = calculate_risk(*arguments, {
        "status": "unavailable",
        "providers": [{"provider": "Test", "lookup_status": "UNAVAILABLE", "verdict": "MALICIOUS"}],
    })
    empty = calculate_risk(*arguments, {"status": "unavailable", "providers": []})
    contradictory_aggregate = calculate_risk(*arguments, {
        "status": "unavailable",
        "providers": [{"provider": "Test", "lookup_status": "MALICIOUS", "verdict": "MALICIOUS"}],
    })

    assert inconsistent["risk_score"] == empty["risk_score"]
    assert contradictory_aggregate["risk_score"] == empty["risk_score"]
    assert not any(item["title"] == "Threat intelligence malicious match" for item in inconsistent["evidence"])
    assert not any(item["title"] == "Threat intelligence malicious match" for item in contradictory_aggregate["evidence"])


def test_confirmed_invalid_tls_certificate_prevents_low_verdict():
    validated = validate_url("https://example.com/")
    features = extract_features(validated)
    result = calculate_risk(
        validated,
        features,
        {
            "dns": {"status": "completed"},
            "rdap": {"status": "completed"},
            "certificate": {
                "status": "completed",
                "valid": False,
                "hostname_match": False,
                "note": "Mocked certificate verification failure.",
            },
        },
        {
            "available": True,
            "status": "completed",
            "prediction": "legitimate",
            "phishing_probability": 0.01,
            "model_version": "test",
        },
        {"status": "no_match", "impersonation_candidates": []},
        {"status": "unavailable", "result": None, "providers": []},
    )

    assert result["verdict"] == "inconclusive"
    assert any(item["title"] == "TLS certificate verification failed" for item in result["evidence"])


def test_tls_certificate_verification_error_is_distinguished_from_unavailable(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeSecureSocket(FakeSocket):
        def settimeout(self, _timeout):
            pass

        def getpeercert(self):
            raise ssl.SSLCertVerificationError("mock certificate verification failure")

    class FakeContext:
        def wrap_socket(self, _sock, server_hostname):
            assert server_hostname == "example.com"
            return FakeSecureSocket()

    loop = asyncio.new_event_loop()
    try:
        monkeypatch.setattr(intelligence.socket, "create_connection", lambda *_args, **_kwargs: FakeSocket())
        monkeypatch.setattr(intelligence.ssl, "create_default_context", FakeContext)
        result = loop.run_until_complete(intelligence.certificate_intelligence(
            "example.com",
            "https",
            resolved_addresses=["8.8.8.8"],
        ))
    finally:
        loop.close()

    assert result["status"] == "completed"
    assert result["valid"] is False
    assert result["verification_error"] == "SSLCertVerificationError"
