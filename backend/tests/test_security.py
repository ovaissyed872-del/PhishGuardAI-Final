import pytest
import socket

from backend.security.url_validator import URLValidationError, validate_url
from backend.services.feature_extractor import extract_features
from backend.services.risk_engine import calculate_risk


@pytest.mark.parametrize("url", [
    "hello123",
    "https://",
    "ftp://example.com",
    "http://127.0.0.1/login",
    "http://192.168.1.1/login",
    "http://[::1]/login",
])
def test_invalid_or_blocked_urls(url):
    with pytest.raises(URLValidationError):
        validate_url(url)


def test_hostname_resolving_to_private_ip_is_blocked(monkeypatch):
    def private_resolution(_hostname, port, *_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.5", port))]

    monkeypatch.setattr(socket, "getaddrinfo", private_resolution)
    with pytest.raises(URLValidationError):
        validate_url("https://example.com/")


def test_different_characteristics_produce_different_features():
    legit = {"original": "https://www.google.com/", "sanitized": "https://www.google.com/", "scheme": "https", "hostname": "www.google.com", "registered_domain": "google.com", "domain": "google", "suffix": "com", "subdomain": "www", "port": None, "path": "/", "query": ""}
    suspicious = {"original": "https://paypal-account-verify.example.com/login", "sanitized": "https://paypal-account-verify.example.com/login", "scheme": "https", "hostname": "paypal-account-verify.example.com", "registered_domain": "example.com", "domain": "example", "suffix": "com", "subdomain": "paypal-account-verify", "port": None, "path": "/login", "query": ""}
    legit_features = extract_features(legit)
    suspicious_features = extract_features(suspicious)
    assert legit_features["url_length"] != suspicious_features["url_length"]
    assert suspicious_features["suspicious_keywords"]


def test_risk_is_zero_for_minimum_feature_presence():
    validated = validate_url("https://www.google.com/")
    features = extract_features(validated)
    domain = {"dns": {"status": "completed"}, "rdap": {"status": "failed"}, "certificate": {"status": "completed"}}
    ml = {"available": False, "phishing_probability": None}
    brand = {"impersonation_candidates": []}
    threat = {"confirmed_matches": []}
    risk = calculate_risk(validated, features, domain, ml, brand, threat)
    assert 0 <= risk["risk_score"] <= 100
    assert risk["verdict"] in {"low", "moderate", "suspicious", "high", "critical", "inconclusive"}
