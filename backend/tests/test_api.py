import pytest
from fastapi.testclient import TestClient

from backend.main import app


client = TestClient(app, headers={"x-api-key": "isolated-test-api-key"})


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["database"] == "not_checked"
    assert "model_load_error" not in response.json()


def test_api_requires_key_for_non_health_routes():
    unauthenticated = TestClient(app, client=("203.0.113.8", 12345))
    response = unauthenticated.get("/api/scans")
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"


def test_invalid_url_rejected():
    response = client.post("/api/scans", json={"url": "hello123"})
    assert response.status_code == 400


def test_private_url_rejected():
    response = client.post("/api/scans", json={"url": "http://127.0.0.1/login"})
    assert response.status_code == 400


def test_scan_history_endpoint():
    response = client.get("/api/scans")
    assert response.status_code == 200
    assert isinstance(response.json()["items"], list)


def test_health_does_not_initialize_the_model_or_database(tmp_path):
    from backend.main import create_app

    database_path = tmp_path / "health.sqlite3"
    isolated_app = create_app(database_path, tmp_path / "models")
    response = TestClient(
        isolated_app,
        headers={"x-api-key": "isolated-test-api-key"},
    ).get("/api/health")
    assert response.json()["machine_learning"] == "not_checked"
    assert response.json()["database"] == "not_checked"
    assert not database_path.exists()


def test_readiness_initializes_only_the_configured_isolated_services(tmp_path):
    from backend.main import create_app

    database_path = tmp_path / "readiness.sqlite3"
    model_path = tmp_path / "isolated-models"
    isolated_app = create_app(database_path, model_path)
    response = TestClient(isolated_app).get("/api/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "database": "ready",
        "machine_learning": "unavailable",
    }
    assert database_path.is_file()
    assert not (model_path / "phishing_model.joblib").exists()


def test_google_scan_does_not_load_production_model():
    response = client.post("/api/scans", json={"url": "https://www.google.com/"})
    assert response.status_code == 200
    report = response.json()
    assert report["model"]["available"] is False
    assert report["model"]["phishing_probability"] is None
    assert "confidence" not in report["model"]
    assert report["model"]["calibration"]["available"] is False
    assert report["model"]["calibration"]["independently_validated"] is False


def test_suspicious_scan_is_independent():
    first = client.post("/api/scans", json={"url": "https://paypal-account-verify.example.com/login"})
    second = client.post("/api/scans", json={"url": "https://www.github.com/"})
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["id"] != second.json()["id"]


def test_isolated_report_does_not_load_production_shap_artifacts():
    response = client.post("/api/scans", json={"url": "https://www.google.com/"})
    assert response.status_code == 200
    report = response.json()
    assert report["ml_explanation"]["available"] is False
    assert report["ml_explanation"]["contributions"] == []


def test_threat_provider_status_is_explicit():
    response = client.post("/api/scans", json={"url": "https://www.google.com/"})
    assert response.status_code == 200
    providers = response.json()["threat_intelligence"]["providers"]
    assert all(provider["lookup_status"] in {
        "MALICIOUS", "SUSPICIOUS", "NO_MATCH", "NOT_CONFIGURED",
        "DISABLED", "RATE_LIMITED", "TIMEOUT", "UNAVAILABLE", "ERROR",
    } for provider in providers)


def test_provider_configuration_endpoint_never_returns_credentials(monkeypatch):
    secret = "do-not-return-or-log-this"
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)
    response = client.get("/api/threat-intelligence/status")
    assert response.status_code == 200
    assert secret not in response.text
    providers = response.json()["providers"]
    assert providers[0]["status"] == "DISABLED"
    assert providers[0]["credential_configured"] is True
    assert providers[0]["enabled"] is False
    assert "connectivity" in response.json()["note"]


def test_known_domain_model_disagreement_is_inconclusive():
    response = client.post("/api/scans", json={"url": "https://github.com"})
    assert response.status_code == 200
    report = response.json()
    assert report["model"]["available"] is False
    assert report["verdict"] == "inconclusive"
    assert not any(item["title"] == "Model/domain disagreement" for item in report["evidence"])
    assert any(item["title"] == "Configured legitimate registered domain" for item in report["evidence"])


def test_reserved_ip_url_is_blocked_before_scanning():
    response = client.post("/api/scans", json={"url": "http://192.0.2.10/account/login"})
    assert response.status_code == 400


def test_phishing_probability_is_not_reported_as_confidence():
    for url in ("https://www.google.com", "https://paypal-account-verify.example.com/login"):
        response = client.post("/api/scans", json={"url": url})
        assert response.status_code == 200
        report = response.json()
        assert "confidence" not in report
        assert report["model"]["calibration"]["independently_validated"] is False


def test_known_domain_suspicious_path_is_not_overridden():
    response = client.post("/api/scans", json={"url": "https://github.com/login"})
    assert response.status_code == 200
    report = response.json()
    assert report["features"]["suspicious_path"] is True
    assert report["risk_score"] > 0
    assert any(item["title"] == "Suspicious path" for item in report["evidence"])
    assert report["verdict"] == "inconclusive"


def test_scan_reports_component_coverage_and_unavailable_providers():
    response = client.post("/api/scans", json={"url": "https://www.google.com"})
    assert response.status_code == 200
    report = response.json()
    coverage = report["detection_coverage"]
    assert coverage["total"] == 7
    assert set(coverage["components"]) == {
        "machine_learning",
        "heuristic_analysis",
        "brand_impersonation",
        "dns_analysis",
        "rdap_analysis",
        "tls_analysis",
        "threat_intelligence",
    }
    assert coverage["components"]["threat_intelligence"]["status"] == "unavailable"
    assert report["threat_intelligence"]["status"] == "unavailable"
    assert coverage["components"]["machine_learning"]["status"] == "unavailable"


def test_pdf_report_includes_assessment_sections():
    scan_response = client.post("/api/scans", json={"url": "https://www.google.com"})
    assert scan_response.status_code == 200
    scan_id = scan_response.json()["id"]
    pdf_response = client.get(f"/api/scans/{scan_id}/report.pdf")
    assert pdf_response.status_code == 200
    assert pdf_response.headers["content-type"] == "application/pdf"


def test_successful_provider_no_match_is_completed_not_unavailable():
    from backend.security.url_validator import validate_url
    from backend.services.feature_extractor import extract_features
    from backend.services.risk_engine import calculate_risk

    validated = validate_url("https://example.com")
    features = extract_features(validated)
    report = calculate_risk(
        validated,
        features,
        {
            "dns": {"status": "completed"},
            "rdap": {"status": "completed"},
            "certificate": {"status": "completed"},
        },
        {
            "available": True,
            "status": "completed",
            "prediction": "legitimate",
            "phishing_probability": 0.01,
            "model_version": "test-model",
        },
        {"status": "no_match", "impersonation_candidates": []},
        {
            "status": "completed",
            "result": "no_match",
            "providers": [{"provider": "VirusTotal", "status": "no_match", "note": "Mock no match."}],
            "confirmed_matches": [],
        },
    )
    component = report["detection_coverage"]["components"]["threat_intelligence"]
    assert component["status"] == "completed"
    assert component["result"] == "no_match"


@pytest.mark.asyncio
async def test_missing_threat_intelligence_credentials_are_unavailable(monkeypatch):
    from backend.services.intelligence import threat_intelligence

    for name in (
        "VIRUSTOTAL_API_KEY",
        "PHISHTANK_API_KEY",
        "GOOGLE_WEBRISK_API_KEY",
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "URLHAUS_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    if hasattr(threat_intelligence, "_cache"):
        threat_intelligence._cache.clear()
    report = await threat_intelligence({
        "scheme": "https",
        "sanitized": "https://unconfigured-provider-audit.example/",
        "query": "",
        "hostname": "unconfigured-provider-audit.example",
        "registered_domain": "example",
        "is_ip_literal": False,
    })
    assert report["status"] == "unavailable"
    assert report["result"] is None
    assert all(provider["lookup_status"] == "NOT_CONFIGURED" for provider in report["providers"])


def test_http_scan_marks_tls_not_applicable():
    response = client.post("/api/scans", json={"url": "http://example.com/login"})
    assert response.status_code == 200
    assert response.json()["detection_coverage"]["components"]["tls_analysis"]["status"] == "not_applicable"


def test_failed_dns_and_tls_are_reported_as_failed(monkeypatch):
    import backend.api.routes as routes

    async def failed_dns(_hostname):
        return {"status": "failed", "note": "Mock DNS failure."}

    async def failed_tls(_hostname, _scheme, **_kwargs):
        return {"status": "failed", "note": "Mock TLS failure."}

    monkeypatch.setattr(routes, "dns_intelligence", failed_dns)
    monkeypatch.setattr(routes, "certificate_intelligence", failed_tls)
    response = client.post("/api/scans", json={"url": "https://example.com"})
    assert response.status_code == 200
    components = response.json()["detection_coverage"]["components"]
    assert components["dns_analysis"]["status"] == "failed"
    assert components["tls_analysis"]["status"] == "failed"


@pytest.mark.parametrize("url", [
    "https://example.com:bad/",
    "https://example.com:65536/",
    "https://example.com:0/",
])
def test_invalid_ports_return_bad_request(url):
    response = client.post("/api/scans", json={"url": url})
    assert response.status_code == 400


def test_ipv4_and_ipv6_literals_are_recognized():
    from backend.security.url_validator import validate_url
    from backend.services.feature_extractor import extract_features

    ipv4 = validate_url("https://8.8.8.8/")
    ipv6 = validate_url("https://[2001:4860:4860::8888]/")
    assert ipv4["is_ip_literal"] is True
    assert ipv6["is_ip_literal"] is True
    assert extract_features(ipv4)["uses_ip"] is True
    assert extract_features(ipv6)["uses_ip"] is True


def test_ipv6_scan_skips_domain_only_checks():
    response = client.post("/api/scans", json={"url": "https://[2001:4860:4860::8888]/"})
    assert response.status_code == 200
    components = response.json()["detection_coverage"]["components"]
    assert components["dns_analysis"]["status"] == "not_applicable"
    assert components["rdap_analysis"]["status"] == "not_applicable"


@pytest.mark.parametrize(("score", "verdict"), [
    (0, "low"),
    (20, "low"),
    (21, "moderate"),
    (40, "moderate"),
    (41, "suspicious"),
    (60, "suspicious"),
    (61, "high"),
    (80, "high"),
    (81, "critical"),
    (100, "critical"),
])
def test_risk_score_verdict_thresholds(score, verdict):
    from backend.services.risk_engine import verdict_for_score

    assert verdict_for_score(score) == verdict


def test_missing_model_is_reported_as_unavailable(tmp_path):
    from backend.ml.model import MLService

    service = MLService(tmp_path)
    assert service.model is None
    assert service.predict({})["status"] == "unavailable"


def test_model_feature_schema_mismatch_disables_model(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from io import BytesIO

    import joblib
    from backend.ml.model import MLService
    import backend.ml.model as model_module

    (tmp_path / "phishing_model.joblib").touch()
    (tmp_path / "phishing_preprocessing.joblib").touch()

    @contextmanager
    def verified_test_artifacts(paths):
        yield {path.name: BytesIO(b"test artifact") for path in paths}

    monkeypatch.setattr(model_module, "_open_verified_artifacts", verified_test_artifacts)
    monkeypatch.setattr(
        joblib,
        "load",
        lambda _path: {"feature_names": ["wrong_feature"], "calibrator": None},
    )
    service = MLService(tmp_path)
    assert service.model is None
    assert "schema" in service.load_error.lower()


def test_test_bootstrap_uses_isolated_database_and_model_paths(monkeypatch):
    from backend.config import DATABASE_PATH, MODEL_DIR, ROOT, project_path
    from backend.main import create_app
    import joblib

    assert project_path("backend/phishguard.db") == ROOT / "backend" / "phishguard.db"
    assert project_path("models") == ROOT / "models"
    app_database = DATABASE_PATH.resolve()
    app_model_dir = MODEL_DIR.resolve()
    assert "phishguard-backend-tests-" in str(app_database)
    assert "phishguard-backend-tests-" in str(app_model_dir)
    assert app_database != (ROOT / "backend" / "phishguard.db").resolve()
    assert app_model_dir != (ROOT / "models").resolve()

    isolated_database = app_database.parent / "factory-check.sqlite3"
    isolated_model_dir = app_model_dir.parent / "factory-check-models"
    isolated_app = create_app(isolated_database, isolated_model_dir)
    assert not hasattr(isolated_app.state, "database")
    assert not isolated_database.exists()

    model_loads = []
    monkeypatch.setattr(joblib, "load", lambda path: model_loads.append(path))
    database, ml_service = isolated_app.state.get_services()
    assert database.path == isolated_database
    assert ml_service.model_dir == isolated_model_dir
    assert isolated_database.resolve() != DATABASE_PATH.resolve()
    assert ml_service.model is None
    assert not isolated_model_dir.exists()
    assert model_loads == []


def test_isolated_scan_makes_no_external_network_requests():
    response = client.post("/api/scans", json={"url": "https://example.com/"})
    assert response.status_code == 200
    assert app.state.network_attempts == []


def test_low_verdict_requires_minimum_external_evidence():
    from backend.security.url_validator import validate_url
    from backend.services.feature_extractor import extract_features
    from backend.services.risk_engine import calculate_risk

    validated = validate_url("https://example.com")
    features = extract_features(validated)
    result = calculate_risk(
        validated,
        features,
        {
            "dns": {"status": "failed"},
            "rdap": {"status": "failed"},
            "certificate": {"status": "failed"},
        },
        {
            "available": True,
            "status": "completed",
            "prediction": "legitimate",
            "phishing_probability": 0.01,
            "model_version": "test-model",
        },
        {"status": "no_match", "impersonation_candidates": []},
        {"status": "unavailable", "providers": [], "confirmed_matches": []},
    )
    assert result["risk_score"] == 0
    assert result["verdict"] == "inconclusive"
    assert result["detection_coverage"]["minimum_evidence_policy"]["satisfied"] is False
