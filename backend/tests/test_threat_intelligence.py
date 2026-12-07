import os

import httpx
import pytest

from backend.services import intelligence
from backend.services.feature_extractor import extract_features
from backend.services.risk_engine import calculate_risk
from backend.security.url_validator import validate_url


PROVIDER_KEYS = tuple(intelligence.THREAT_INTELLIGENCE_PROVIDERS.values())


@pytest.fixture(autouse=True)
def clear_provider_state(monkeypatch, request):
    with intelligence._THREAT_STATE_LOCK:
        intelligence._THREAT_CACHE.clear()
        intelligence._THREAT_CALLS.clear()
    for name in PROVIDER_KEYS:
        monkeypatch.delenv(name, raising=False)
    for name in (
        "PHISHGUARD_THREAT_INTEL_ENABLED",
        "VIRUSTOTAL_PRIVATE_API_AUTHORIZED",
        "PHISHTANK_USAGE_APPROVED",
        "URLHAUS_COMMERCIAL_USE_APPROVED",
        "PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS",
        "THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS",
    ):
        monkeypatch.delenv(name, raising=False)


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body

    def json(self):
        return self.body


class FakeAsyncClient:
    responder = None
    calls = []
    init_options = []

    def __init__(self, *_args, **_kwargs):
        type(self).init_options.append(_kwargs)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return type(self).responder("GET", url, kwargs)

    async def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return type(self).responder("POST", url, kwargs)


def install_fake_client(monkeypatch, responder):
    FakeAsyncClient.responder = responder
    FakeAsyncClient.calls = []
    FakeAsyncClient.init_options = []
    monkeypatch.setattr(intelligence.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("VIRUSTOTAL_PRIVATE_API_AUTHORIZED", "true")
    monkeypatch.setenv("PHISHTANK_USAGE_APPROVED", "true")
    monkeypatch.setenv("URLHAUS_COMMERCIAL_USE_APPROVED", "true")
    monkeypatch.setenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", "example.test,other.test")


def validated_url(url="https://example.test/"):
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    hostname = parts.hostname or ""
    labels = hostname.split(".")
    registered_domain = ".".join(labels[-2:]) if len(labels) >= 2 else hostname
    return {
        "sanitized": url,
        "query": parts.query,
        "path": parts.path,
        "scheme": parts.scheme,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "is_ip_literal": False,
    }


@pytest.mark.asyncio
async def test_each_provider_uses_its_documented_endpoint_and_auth(monkeypatch):
    for name in PROVIDER_KEYS:
        monkeypatch.setenv(name, f"test-secret-{name}")

    def respond(method, url, kwargs):
        if "virustotal.com" in url:
            return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0}}}})
        if "webrisk.googleapis.com" in url:
            return FakeResponse(200, {"threat": {"threatTypes": ["SOCIAL_ENGINEERING"]}})
        if "phishtank.com" in url:
            return FakeResponse(200, {"results": {"in_database": "y", "verified": "y", "valid": "y"}})
        return FakeResponse(200, {"query_status": "online", "tags": ["test-category"]})

    install_fake_client(monkeypatch, respond)
    report = await intelligence.threat_intelligence(validated_url())

    by_name = {item["provider"]: item for item in report["providers"]}
    assert by_name["VirusTotal"]["verdict"] == "MALICIOUS"
    assert by_name["Google Web Risk"]["verdict"] == "MALICIOUS"
    assert by_name["PhishTank"]["verdict"] == "MALICIOUS"
    assert by_name["URLhaus"]["verdict"] == "SUSPICIOUS"
    assert by_name["URLhaus"]["evidence_details"][0]["category"] == "malware_distribution"
    assert report["result"] == "MALICIOUS"

    calls = FakeAsyncClient.calls
    assert len(calls) == 4
    assert all(options["follow_redirects"] is False for options in FakeAsyncClient.init_options)
    vt_call = next(call for call in calls if "virustotal.com" in call[1])
    assert vt_call[0] == "GET"
    assert vt_call[2]["headers"]["x-apikey"] == "test-secret-VIRUSTOTAL_API_KEY"
    web_risk = next(call for call in calls if "webrisk.googleapis.com" in call[1])
    assert web_risk[2]["params"]["threatTypes"] == "SOCIAL_ENGINEERING"
    phishtank = next(call for call in calls if "phishtank.com" in call[1])
    assert phishtank[2]["data"]["app_key"] == "test-secret-PHISHTANK_API_KEY"
    urlhaus = next(call for call in calls if "urlhaus-api.abuse.ch" in call[1])
    assert urlhaus[2]["data"]["Auth-Key"] == "test-secret-URLHAUS_API_KEY"
    assert "Auth-Key" not in urlhaus[2].get("headers", {})
    assert all(
        call[2].get("params", {}).get("uri", "https://example.test/") == "https://example.test/"
        for call in calls
    )


@pytest.mark.asyncio
async def test_provider_no_match_is_not_a_legitimacy_verdict(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret-vt")

    def respond(_method, _url, _kwargs):
        return FakeResponse(404, {"error": {"code": "NotFoundError"}})

    install_fake_client(monkeypatch, respond)
    report = await intelligence.threat_intelligence(validated_url())
    provider = next(item for item in report["providers"] if item["provider"] == "VirusTotal")
    assert provider["lookup_status"] == "NO_MATCH"
    assert provider["verdict"] == "NO_MATCH"
    assert "does not establish legitimacy" in report["note"]


@pytest.mark.asyncio
async def test_unexpected_virustotal_404_is_not_reported_as_no_match(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret-vt")
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(404, {"error": {"code": "ForbiddenError"}}))

    report = await intelligence.threat_intelligence(validated_url())

    assert report["providers"][0]["lookup_status"] == "ERROR"
    assert report["providers"][0]["error_information"]["code"] == "unexpected_not_found"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query_status", "expected_status", "expected_error"),
    [
        ("auth_error", "ERROR", "invalid_credentials"),
        ("invalid_auth_key", "ERROR", "invalid_credentials"),
        ("rate_limit_exceeded", "RATE_LIMITED", "provider_rate_limit"),
    ],
)
async def test_urlhaus_explicit_auth_and_rate_limit_responses(
    monkeypatch, query_status, expected_status, expected_error
):
    monkeypatch.setenv("URLHAUS_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(200, {"query_status": query_status}))

    report = await intelligence.threat_intelligence(validated_url())
    provider = next(item for item in report["providers"] if item["provider"] == "URLhaus")

    assert provider["lookup_status"] == expected_status
    assert provider["error_information"]["code"] == expected_error


@pytest.mark.asyncio
async def test_missing_credentials_are_not_configured_and_do_not_request(monkeypatch):
    def fail_if_requested(*_args, **_kwargs):
        raise AssertionError("A provider request was made without credentials.")

    install_fake_client(monkeypatch, fail_if_requested)
    report = await intelligence.threat_intelligence(validated_url())
    assert report["status"] == "unavailable"
    assert report["result"] is None
    assert len(report["providers"]) == 4
    assert {item["lookup_status"] for item in report["providers"]} == {"NOT_CONFIGURED"}
    assert FakeAsyncClient.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [401, 403])
async def test_invalid_provider_credentials_are_reported_without_echoing_secret(monkeypatch, status_code):
    secret = "never-return-this-provider-secret"
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(status_code, {}))
    report = await intelligence.threat_intelligence(validated_url())
    provider = report["providers"][0]
    assert provider["lookup_status"] == "ERROR"
    assert provider["error_information"]["code"] == "invalid_credentials_or_entitlement"
    assert secret not in repr(report)


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [429, 509])
async def test_provider_rate_limits_are_reported(monkeypatch, status_code):
    monkeypatch.setenv("PHISHTANK_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(status_code, {}))
    report = await intelligence.threat_intelligence(validated_url())
    phishtank = next(item for item in report["providers"] if item["provider"] == "PhishTank")
    assert phishtank["lookup_status"] == "RATE_LIMITED"


@pytest.mark.asyncio
async def test_provider_timeout_has_one_bounded_retry(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("VIRUSTOTAL_PRIVATE_API_AUTHORIZED", "true")
    monkeypatch.setenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", "example.test")

    class TimeoutClient(FakeAsyncClient):
        async def get(self, url, **kwargs):
            self.calls.append(("GET", url, kwargs))
            raise httpx.TimeoutException("private URL or credential must not be returned")

    monkeypatch.setattr(intelligence.httpx, "AsyncClient", TimeoutClient)
    TimeoutClient.calls = []
    report = await intelligence.threat_intelligence(validated_url())
    assert report["providers"][0]["lookup_status"] == "TIMEOUT"
    assert len(TimeoutClient.calls) == 2
    assert "private URL" not in repr(report)


@pytest.mark.asyncio
async def test_malformed_provider_response_is_an_error(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(200, {"unexpected": True}))
    report = await intelligence.threat_intelligence(validated_url())
    assert report["providers"][0]["lookup_status"] == "ERROR"
    assert report["providers"][0]["error_information"]["code"] == "malformed_response"


def test_offline_diagnostics_report_configuration_without_http(monkeypatch):
    from backend.scripts import threat_provider_diagnostics as diagnostics

    secret = "diagnostic-secret-never-render"
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("VIRUSTOTAL_PRIVATE_API_AUTHORIZED", "true")

    def forbidden_client(*_args, **_kwargs):
        pytest.fail("Offline diagnostics attempted HTTP.")

    monkeypatch.setattr(diagnostics.httpx, "AsyncClient", forbidden_client)
    report = __import__("asyncio").run(diagnostics.collect_diagnostics())

    assert len(report["providers"]) == 4
    assert report["providers"][0]["configuration_status"] == "CONFIGURED"
    assert report["providers"][0]["api_connectivity"] == "NOT_TESTED"
    assert secret not in repr(report)


def test_opt_in_diagnostics_uses_only_official_google_test_uri(monkeypatch):
    from backend.scripts import threat_provider_diagnostics as diagnostics

    monkeypatch.setenv("GOOGLE_WEBRISK_API_KEY", "diagnostic-secret")
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS", "true")
    calls = []

    class DiagnosticResponse:
        status_code = 200

        def json(self):
            return {"threat": {"threatTypes": ["MALWARE"]}}

    class DiagnosticClient:
        def __init__(self, *_args, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def get(self, url, *, params):
            calls.append((url, params))
            return DiagnosticResponse()

    monkeypatch.setattr(diagnostics.httpx, "AsyncClient", DiagnosticClient)
    report = __import__("asyncio").run(diagnostics.collect_diagnostics(
        selected_providers={"Google Web Risk"},
        live_requested=True,
        confirmation_provided=True,
    ))

    assert len(calls) == 1
    assert calls[0][0] == "https://webrisk.googleapis.com/v1/uris:search"
    assert calls[0][1]["uri"] == diagnostics.GOOGLE_DOCUMENTED_TEST_URI
    assert calls[0][1]["threatTypes"] == "MALWARE"
    assert report["providers"][0]["authentication_status"] == "ACCEPTED"
    assert report["providers"][0]["api_connectivity"] == "CONNECTED"
    assert "diagnostic-secret" not in repr(report)


def test_live_diagnostics_require_flag_and_explicit_confirmation(monkeypatch):
    from backend.scripts import threat_provider_diagnostics as diagnostics

    monkeypatch.setenv("GOOGLE_WEBRISK_API_KEY", "diagnostic-secret")
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS", "true")

    def forbidden_client(*_args, **_kwargs):
        pytest.fail("Live diagnostics ran without explicit confirmation.")

    monkeypatch.setattr(diagnostics.httpx, "AsyncClient", forbidden_client)
    report = __import__("asyncio").run(diagnostics.collect_diagnostics(
        selected_providers={"Google Web Risk"},
        live_requested=True,
        confirmation_provided=False,
    ))

    assert report["live_authorized"] is False
    assert report["providers"][0]["error"]["code"] == "explicit_approval_required"


@pytest.mark.asyncio
async def test_provider_cache_expires_and_exposes_cache_state(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("THREAT_INTEL_VIRUSTOTAL_CACHE_TTL_SECONDS", "1")
    install_fake_client(
        monkeypatch,
        lambda *_args: FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}}}),
    )

    first = await intelligence.threat_intelligence(validated_url())
    second = await intelligence.threat_intelligence(validated_url())
    assert first["providers"][0]["cache_status"] == "NOT_USED"
    assert second["providers"][0]["cache_status"] == "CACHED"
    assert len(FakeAsyncClient.calls) == 1

    await __import__("asyncio").sleep(1.05)
    third = await intelligence.threat_intelligence(validated_url())
    assert third["providers"][0]["cache_status"] == "NOT_USED"
    assert len(FakeAsyncClient.calls) == 2


@pytest.mark.asyncio
async def test_google_webrisk_cache_does_not_exceed_provider_expiration(monkeypatch):
    import datetime

    monkeypatch.setenv("GOOGLE_WEBRISK_API_KEY", "secret-google")
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=3)).isoformat()
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(200, {
        "threat": {"threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": expires},
    }))

    result = await intelligence.threat_intelligence(validated_url())
    assert result["providers"][1]["lookup_status"] == "MALICIOUS"
    cache_entry = intelligence._THREAT_CACHE[("Google Web Risk", intelligence._safe_url_key("https://example.test/"))]
    assert 0 < cache_entry["expires_at"] - __import__("time").monotonic() <= 3


@pytest.mark.asyncio
async def test_provider_disagreement_is_disclosed(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret-vt")
    monkeypatch.setenv("GOOGLE_WEBRISK_API_KEY", "secret-google")

    def respond(_method, url, _kwargs):
        if "virustotal.com" in url:
            return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}})
        return FakeResponse(200, {})

    install_fake_client(monkeypatch, respond)
    report = await intelligence.threat_intelligence(validated_url())
    assert report["provider_disagreement"] is True
    assert report["disagreement_details"]["malicious_or_suspicious"] == ["VirusTotal"]
    assert report["disagreement_details"]["no_match"] == ["Google Web Risk"]


@pytest.mark.asyncio
async def test_partial_provider_configuration_has_explicit_coverage(monkeypatch):
    monkeypatch.setenv("PHISHTANK_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: FakeResponse(200, {"results": {"in_database": "n"}}))
    report = await intelligence.threat_intelligence(validated_url())
    statuses = {item["lookup_status"] for item in report["providers"]}
    assert statuses == {"NOT_CONFIGURED", "NO_MATCH"}
    assert report["evidence_coverage"] == {"configured": 1, "successful": 1, "total": 4}


@pytest.mark.asyncio
async def test_all_provider_transport_failures_are_reported_as_unavailable(monkeypatch):
    for name in PROVIDER_KEYS:
        monkeypatch.setenv(name, "configured-test-key")

    def fail_request(*_args):
        raise httpx.ConnectError("provider URL and API key must not be echoed")

    install_fake_client(monkeypatch, fail_request)
    report = await intelligence.threat_intelligence(validated_url())
    assert report["status"] == "unavailable"
    assert report["result"] is None
    assert {item["lookup_status"] for item in report["providers"]} == {"UNAVAILABLE"}
    assert "configured-test-key" not in repr(report)
    assert "provider URL" not in repr(report)


@pytest.mark.asyncio
async def test_one_provider_failure_does_not_discard_another_result(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "configured-test-key")
    monkeypatch.setenv("GOOGLE_WEBRISK_API_KEY", "configured-test-key")

    def respond(_method, url, _kwargs):
        if "virustotal.com" in url:
            return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}})
        raise httpx.ConnectError("provider unavailable")

    install_fake_client(monkeypatch, respond)
    report = await intelligence.threat_intelligence(validated_url())
    by_name = {item["provider"]: item for item in report["providers"]}
    assert report["status"] == "completed"
    assert by_name["VirusTotal"]["lookup_status"] == "MALICIOUS"
    assert by_name["Google Web Risk"]["lookup_status"] == "UNAVAILABLE"


@pytest.mark.asyncio
async def test_local_request_rate_limit_is_enforced(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("THREAT_INTEL_MAX_REQUESTS_PER_MINUTE", "1")
    install_fake_client(
        monkeypatch,
        lambda *_args: FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {}}}}),
    )
    await intelligence.threat_intelligence(validated_url())
    second = await intelligence.threat_intelligence(validated_url("https://other.test/"))
    assert second["providers"][0]["lookup_status"] == "RATE_LIMITED"
    assert second["providers"][0]["lookup_timestamp"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("url", [
    "https://example.test/path?session=private-value",
    "https://example.test/auth/abcDEF0123456789abcDEF0123456789",
])
async def test_sensitive_url_is_not_sent_to_providers(monkeypatch, url):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("PHISHTANK_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: pytest.fail("Sensitive URL was sent externally."))
    report = await intelligence.threat_intelligence({
        **validated_url(url),
        "query": "session=private-value" if "?" in url else "",
    })
    assert FakeAsyncClient.calls == []
    assert report["providers"][0]["lookup_status"] == "UNAVAILABLE"
    assert report["providers"][0]["error_information"]["code"] == "privacy_policy"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("url", "host", "code"),
    [
        ("https://example.test/account/user@example.com", "example.test", "path_blocked_for_privacy"),
        ("https://alice.example.test/", "alice.example.test", "subdomain_blocked_for_privacy"),
        ("https://192.168.1.10/", "192.168.1.10", "ip_address_blocked"),
        ("https://12345678.example.test/", "12345678.example.test", "subdomain_blocked_for_privacy"),
    ],
)
async def test_identifier_path_subdomain_and_ip_never_reach_providers(monkeypatch, url, host, code):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: pytest.fail("A privacy-blocked URL was sent externally."))
    validated = validated_url(url)
    validated["hostname"] = host
    validated["registered_domain"] = "example.test"
    report = await intelligence.threat_intelligence(validated)

    assert FakeAsyncClient.calls == []
    provider = report["providers"][0]
    assert provider["lookup_status"] == "UNAVAILABLE"
    assert provider["error_information"]["code"] == code


@pytest.mark.asyncio
async def test_personal_data_like_registered_domain_never_reaches_providers(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    install_fake_client(monkeypatch, lambda *_args: pytest.fail("A potentially personal domain was sent externally."))
    monkeypatch.setenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", "example.test,12345678.test")
    validated = validated_url("https://12345678.test/")
    validated["hostname"] = "12345678.test"
    validated["registered_domain"] = "12345678.test"

    report = await intelligence.threat_intelligence(validated)

    assert FakeAsyncClient.calls == []
    assert report["providers"][0]["error_information"]["code"] == "possible_personal_data_blocked"


@pytest.mark.asyncio
async def test_registered_domain_must_be_explicitly_allowlisted(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("VIRUSTOTAL_PRIVATE_API_AUTHORIZED", "true")
    monkeypatch.delenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", raising=False)
    install_fake_client(monkeypatch, lambda *_args: pytest.fail("A non-allowlisted domain was sent externally."))
    monkeypatch.delenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", raising=False)

    report = await intelligence.threat_intelligence(validated_url())

    assert FakeAsyncClient.calls == []
    assert report["providers"][0]["lookup_status"] == "UNAVAILABLE"
    assert report["providers"][0]["error_information"]["code"] == "registered_domain_blocked"



@pytest.mark.asyncio
async def test_external_provider_lookups_are_disabled_by_default(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("VIRUSTOTAL_PRIVATE_API_AUTHORIZED", "true")
    install_fake_client(monkeypatch, lambda *_args: pytest.fail("External lookup should be disabled."))
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "false")

    report = await intelligence.threat_intelligence(validated_url())

    assert FakeAsyncClient.calls == []
    assert report["providers"][0]["lookup_status"] == "DISABLED"
    assert report["providers"][0]["error_information"]["code"] == "lookups_disabled"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("provider_key", "approval_key"),
    [
        ("VIRUSTOTAL_API_KEY", "VIRUSTOTAL_PRIVATE_API_AUTHORIZED"),
        ("URLHAUS_API_KEY", "URLHAUS_COMMERCIAL_USE_APPROVED"),
        ("PHISHTANK_API_KEY", "PHISHTANK_USAGE_APPROVED"),
    ],
)
async def test_provider_terms_gate_blocks_unapproved_provider(monkeypatch, provider_key, approval_key):
    monkeypatch.setenv(provider_key, "secret")
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.delenv(approval_key, raising=False)
    install_fake_client(monkeypatch, lambda *_args: pytest.fail("Unapproved provider was called."))
    monkeypatch.delenv(approval_key, raising=False)

    report = await intelligence.threat_intelligence(validated_url())
    provider = next(
        item for item in report["providers"]
        if intelligence.THREAT_INTELLIGENCE_PROVIDERS[item["provider"]] == provider_key
    )
    assert provider["lookup_status"] == "DISABLED"
    assert provider["error_information"]["code"] == "terms_review_required"
    assert FakeAsyncClient.calls == []


def test_provider_configuration_does_not_expose_credentials(monkeypatch):
    secret = "provider-secret-that-must-not-leak"
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret)
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("VIRUSTOTAL_PRIVATE_API_AUTHORIZED", "true")
    monkeypatch.setenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", "example.test")
    config = intelligence.threat_provider_configuration()
    assert secret not in repr(config)
    assert config["providers"][0]["status"] == "CONFIGURED"


def test_provider_configuration_explains_terms_gate(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    monkeypatch.setenv("PHISHGUARD_THREAT_INTEL_ENABLED", "true")
    config = intelligence.threat_provider_configuration()

    assert config["providers"][0]["status"] == "DISABLED"
    assert config["providers"][0]["enabled"] is False
    assert config["providers"][0]["terms_approved"] is False


def test_malicious_provider_evidence_increases_risk_without_double_counting():
    validated = validate_url("https://example.com/")
    features = extract_features(validated)
    common = (
        validated,
        features,
        {"dns": {"status": "failed"}, "rdap": {"status": "failed"}, "certificate": {"status": "failed"}},
        {"available": False, "phishing_probability": None},
        {"impersonation_candidates": []},
    )
    baseline = calculate_risk(*common, {"providers": [], "confirmed_matches": []})
    one_provider = calculate_risk(*common, {
        "providers": [{"provider": "VirusTotal", "lookup_status": "MALICIOUS", "verdict": "MALICIOUS"}],
    })
    corroborated = calculate_risk(*common, {
        "providers": [
            {"provider": "VirusTotal", "lookup_status": "MALICIOUS", "verdict": "MALICIOUS"},
            {"provider": "PhishTank", "lookup_status": "MALICIOUS", "verdict": "MALICIOUS"},
        ],
    })
    assert baseline["risk_score"] == 0
    assert one_provider["risk_score"] == 45
    assert one_provider["verdict"] == "suspicious"
    assert corroborated["risk_score"] == 65
    assert corroborated["verdict"] == "high"


def test_no_match_does_not_reduce_risk_and_disagreement_is_visible():
    validated = validate_url("https://example.com/login")
    features = extract_features(validated)
    arguments = (
        validated,
        features,
        {"dns": {"status": "failed"}, "rdap": {"status": "failed"}, "certificate": {"status": "failed"}},
        {"available": False, "phishing_probability": None},
        {"impersonation_candidates": []},
    )
    positive = calculate_risk(*arguments, {
        "providers": [{"provider": "PhishTank", "verdict": "MALICIOUS"}],
    })
    disputed = calculate_risk(*arguments, {
        "providers": [
            {"provider": "PhishTank", "verdict": "MALICIOUS"},
            {"provider": "VirusTotal", "verdict": "NO_MATCH"},
        ],
    })
    assert disputed["risk_score"] == positive["risk_score"]
    assert any(item["title"] == "Threat intelligence provider disagreement" for item in disputed["evidence"])
