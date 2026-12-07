from fastapi.testclient import TestClient

from backend.main import app


client = TestClient(app, headers={"x-api-key": "isolated-test-api-key"})


def test_scan_to_dashboard_history_and_report_lifecycle():
    baseline = client.post("/api/scans", json={"url": "https://example.com/"})
    suspicious = client.post(
        "/api/scans",
        json={"url": "http://paypal-account-verify.example.net/login?token=redacted"},
    )

    assert baseline.status_code == suspicious.status_code == 200
    baseline_report = baseline.json()
    suspicious_report = suspicious.json()
    assert suspicious_report["risk_score"] > baseline_report["risk_score"]
    assert suspicious_report["model"]["available"] is False
    assert suspicious_report["model"]["phishing_probability"] is None
    assert suspicious_report["threat_intelligence"]["status"] == "unavailable"
    assert suspicious_report["verdict"] != "low"
    assert suspicious_report["url"] == "http://paypal-account-verify.example.net/"
    assert all(
        provider["lookup_status"] in {"NOT_CONFIGURED", "DISABLED", "UNAVAILABLE"}
        for provider in suspicious_report["threat_intelligence"]["providers"]
    )

    history = client.get("/api/scans")
    dashboard = client.get("/api/dashboard")
    fetched = client.get(f"/api/scans/{suspicious_report['id']}")
    json_report = client.get(f"/api/scans/{suspicious_report['id']}/report.json")
    pdf_report = client.get(f"/api/scans/{suspicious_report['id']}/report.pdf")

    assert history.status_code == dashboard.status_code == fetched.status_code == 200
    assert json_report.status_code == 200
    assert pdf_report.status_code == 200
    assert pdf_report.headers["content-type"] == "application/pdf"
    assert dashboard.json()["total_scans"] == 2
    assert {item["id"] for item in history.json()["items"]} == {
        baseline_report["id"],
        suspicious_report["id"],
    }
    assert fetched.json()["risk_score"] == suspicious_report["risk_score"]
    assert json_report.json()["id"] == suspicious_report["id"]

    deleted = client.delete(f"/api/scans/{baseline_report['id']}")
    assert deleted.status_code == 200
    assert client.get("/api/dashboard").json()["total_scans"] == 1
    assert client.get(f"/api/scans/{baseline_report['id']}").status_code == 404


def test_empty_and_malformed_scan_inputs_return_validation_errors():
    empty = client.post("/api/scans", json={"url": ""})
    malformed = client.post("/api/scans", json={"url": "not a URL"})

    assert empty.status_code == 422
    assert malformed.status_code == 400
    assert "detail" in empty.json()
    assert "detail" in malformed.json()
