import asyncio
import socket

from fastapi.testclient import TestClient

import backend.main as main
from backend.security.url_validator import URLValidationError, validate_url
from backend.services.intelligence import certificate_intelligence


client = TestClient(main.app, headers={"x-api-key": "isolated-test-api-key"})


def test_url_validator_rejects_local_hostnames_and_backslash_authority():
    for url in (
        "http://localhost/",
        "http://metadata.google.internal/",
        "http://example.com\\@127.0.0.1/",
        "http://user@example.com/",
        "file:///etc/passwd",
    ):
        try:
            validate_url(url)
        except URLValidationError:
            continue
        raise AssertionError(f"Unsafe URL was accepted: {url}")


def test_dns_failure_does_not_allow_a_later_tls_resolution(monkeypatch):
    def failed_resolution(*_args, **_kwargs):
        raise socket.gaierror("mock lookup failure")

    connect_calls = []
    monkeypatch.setattr(socket, "getaddrinfo", failed_resolution)
    monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: connect_calls.append(args))

    validated = validate_url("https://example.com/")
    result = asyncio.run(certificate_intelligence(
        validated["hostname"],
        validated["scheme"],
        port=443,
        resolved_addresses=validated["resolved_addresses"],
    ))

    assert validated["resolved_addresses"] == []
    assert result["status"] == "failed"
    assert connect_calls == []


def test_tls_inspection_rejects_a_private_pinned_address(monkeypatch):
    connect_calls = []
    monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: connect_calls.append(args))

    result = asyncio.run(certificate_intelligence(
        "example.com",
        "https",
        port=443,
        resolved_addresses=["127.0.0.1"],
    ))

    assert result["status"] == "failed"
    assert connect_calls == []


def test_rdap_redirects_are_not_followed(monkeypatch):
    from backend.services import intelligence

    client_options = []
    requested_urls = []

    class RedirectResponse:
        status_code = 302

        def raise_for_status(self):
            raise RuntimeError("redirect response")

    class MockClient:
        def __init__(self, **kwargs):
            client_options.append(kwargs)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def get(self, url):
            requested_urls.append(url)
            return RedirectResponse()

    monkeypatch.setattr(intelligence.httpx, "AsyncClient", MockClient)
    result = asyncio.run(intelligence.rdap_intelligence("example.com"))

    assert result["status"] == "failed"
    assert client_options == [{"timeout": 5.0, "follow_redirects": False}]
    assert requested_urls == ["https://rdap.org/domain/example.com"]


def test_scan_response_omits_path_query_and_fragment_secrets():
    secret = "sensitive-value-must-not-be-returned"
    response = client.post(
        "/api/scans",
        json={"url": f"https://example.com/private/{secret}?email={secret}#fragment"},
    )
    assert response.status_code == 200
    body = response.text
    assert secret not in body
    assert response.json()["url"] == "https://example.com/"
    assert response.json()["url_details_redacted"] is True
    assert response.headers["cache-control"] == "no-store"


def test_oversized_api_body_is_rejected_with_413():
    response = client.post(
        "/api/scans",
        content=b"x" * 16_385,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    assert response.headers["x-content-type-options"] == "nosniff"


def test_api_rate_limit_returns_429():
    for _ in range(30):
        response = client.get("/api/health")
        assert response.status_code == 200
    response = client.get("/api/health")
    assert response.status_code == 429
    assert response.headers["cache-control"] == "no-store"


def test_scan_rejects_extra_fields_and_non_string_url():
    extra_field = client.post("/api/scans", json={"url": "https://example.com/", "shell": "ignored"})
    non_string = client.post("/api/scans", json={"url": 123})
    assert extra_field.status_code == 422
    assert non_string.status_code == 422


def test_non_loopback_requests_require_a_configured_api_key(monkeypatch):
    monkeypatch.setattr(main, "API_KEY", "")
    remote_client = TestClient(main.app, client=("203.0.113.8", 12345))
    loopback_client = TestClient(main.app, client=("127.0.0.1", 12345))

    assert remote_client.get("/api/scans").status_code == 401
    assert loopback_client.get("/api/scans").status_code == 200


def test_invalid_scan_identifier_is_rejected():
    response = client.get("/api/scans/not-a-uuid")
    assert response.status_code == 422


def test_history_filter_is_parameterized_and_wildcards_are_literal():
    scanned = client.post("/api/scans", json={"url": "https://example.com/"})
    assert scanned.status_code == 200
    response = client.get("/api/scans", params={"search": "%' OR 1=1 --"})
    assert response.status_code == 200
    assert response.json()["items"] == []
    invalid_filter = client.get("/api/scans", params={"verdict": "low' OR 1=1 --"})
    assert invalid_filter.status_code == 422


def test_api_cors_and_security_headers_are_restrictive():
    response = client.get("/api/health")
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'none'" in response.headers["content-security-policy"]

    preflight = client.options(
        "/api/scans",
        headers={
            "Origin": "https://untrusted.invalid",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in preflight.headers


def test_model_artifact_integrity_fails_before_deserialization(tmp_path, monkeypatch):
    import joblib
    from backend.ml import model

    model_path = tmp_path / "phishing_model.joblib"
    preprocessing_path = tmp_path / "phishing_preprocessing.joblib"
    model_path.write_bytes(b"untrusted model payload")
    preprocessing_path.write_bytes(b"untrusted preprocessing payload")
    loads = []
    monkeypatch.setattr(joblib, "load", lambda path: loads.append(path))

    try:
        model._verify_trusted_artifacts([model_path, preprocessing_path])
    except ValueError as exc:
        assert "checksum" in str(exc).lower()
    else:
        raise AssertionError("Tampered artifacts passed checksum validation.")
    assert loads == []


def test_model_loader_deserializes_the_verified_open_files(tmp_path, monkeypatch):
    import hashlib
    from types import SimpleNamespace

    import joblib
    from backend.ml import model
    from backend.services.feature_extractor import INFERENCE_FEATURE_NAMES

    model_path = tmp_path / "phishing_model.joblib"
    preprocessing_path = tmp_path / "phishing_preprocessing.joblib"
    model_bytes = b"verified model bytes"
    preprocessing_bytes = b"verified preprocessing bytes"
    model_path.write_bytes(model_bytes)
    preprocessing_path.write_bytes(preprocessing_bytes)
    monkeypatch.setattr(model, "TRUSTED_ARTIFACT_SHA256", {
        model_path.name: hashlib.sha256(model_bytes).hexdigest(),
        preprocessing_path.name: hashlib.sha256(preprocessing_bytes).hexdigest(),
    })

    loaded_contents = []

    def load_verified_file(artifact):
        assert hasattr(artifact, "read")
        loaded_contents.append(artifact.read())
        if loaded_contents[-1] == preprocessing_bytes:
            return {
                "feature_names": list(INFERENCE_FEATURE_NAMES),
                "target_semantics": model.MODEL_TARGET_SEMANTICS,
                "calibrator": None,
            }
        return SimpleNamespace(classes_=[0, 1], n_features_in_=len(INFERENCE_FEATURE_NAMES))

    monkeypatch.setattr(joblib, "load", load_verified_file)
    service = model.MLService(tmp_path)

    assert service.model is not None
    assert loaded_contents == [preprocessing_bytes, model_bytes]


def test_model_prediction_exception_is_not_a_legitimate_verdict():
    from backend.ml.model import MLService

    class BrokenEstimator:
        classes_ = [0, 1]

        def predict_proba(self, _features):
            raise RuntimeError("private model path should not be returned")

    service = MLService.__new__(MLService)
    service.model = BrokenEstimator()
    service.preprocessing = {"calibrator": None}
    service.metadata = {"model_version": "test"}
    result = service.predict({
        "url_length": 10,
        "hostname_length": 10,
        "subdomain_count": 0,
        "uses_ip": 0,
        "excessive_hyphens": 0,
        "url_encoded": 0,
        "punycode": 0,
        "unicode_impersonation": 0,
        "suspicious_path": 0,
        "suspicious_query": 0,
        "uses_https": 1,
        "url_entropy": 1.0,
    })
    assert result["status"] == "failed"
    assert result["prediction"] is None
    assert result["phishing_probability"] is None
    assert "legitimate" not in result["note"].lower()
    assert "private model path" not in result["note"]
