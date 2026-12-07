import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import time
from datetime import datetime, timezone
from threading import Lock
from urllib.parse import unquote, urlsplit

import httpx

from backend.services.feature_extractor import BRANDS


logger = logging.getLogger(__name__)


THREAT_INTELLIGENCE_PROVIDERS = {
    "VirusTotal": "VIRUSTOTAL_API_KEY",
    "Google Web Risk": "GOOGLE_WEBRISK_API_KEY",
    "PhishTank": "PHISHTANK_API_KEY",
    "URLhaus": "URLHAUS_API_KEY",
}
_THREAT_CACHE = {}
_THREAT_CALLS = {}
_THREAT_CACHE_KEY = secrets.token_bytes(32)
_THREAT_STATE_LOCK = Lock()
_THREAT_TIMEOUT_SECONDS = 5.0
_THREAT_MAX_RETRIES = 1
_THREAT_RATE_LIMIT_PER_MINUTE = 4
_PROVIDER_CACHE_TTLS = {
    "VirusTotal": 900,
    "Google Web Risk": 300,
    "PhishTank": 900,
    "URLhaus": 900,
}
_PROVIDER_TERMS_APPROVALS = {
    "VirusTotal": "VIRUSTOTAL_PRIVATE_API_AUTHORIZED",
    "PhishTank": "PHISHTANK_USAGE_APPROVED",
    "URLhaus": "URLHAUS_COMMERCIAL_USE_APPROVED",
}


def _is_enabled(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _provider_terms_approved(provider: str) -> bool:
    approval_env = _PROVIDER_TERMS_APPROVALS.get(provider)
    return approval_env is None or _is_enabled(os.getenv(approval_env))


def _allowed_registered_domains() -> set[str]:
    return {
        domain.strip().rstrip(".").lower()
        for domain in os.getenv("THREAT_INTEL_ALLOWED_REGISTERED_DOMAINS", "").split(",")
        if domain.strip()
    }


def _environment_integer(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return min(maximum, max(minimum, value))


def threat_provider_configuration() -> dict:
    integration_enabled = _is_enabled(os.getenv("PHISHGUARD_THREAT_INTEL_ENABLED"))
    allowed_domains = _allowed_registered_domains()
    providers = []
    for name, env_name in THREAT_INTELLIGENCE_PROVIDERS.items():
        configured = bool(os.getenv(env_name, "").strip())
        terms_approved = _provider_terms_approved(name)
        enabled = configured and integration_enabled and terms_approved and bool(allowed_domains)
        if not configured:
            status = "NOT_CONFIGURED"
            note = "No backend credential is configured."
        elif not terms_approved:
            status = "DISABLED"
            note = "Provider usage terms or commercial entitlement have not been approved by the operator."
        elif not integration_enabled:
            status = "DISABLED"
            note = "External provider lookups are disabled by backend policy."
        elif not allowed_domains:
            status = "DISABLED"
            note = "No registered domains are approved for external lookup."
        else:
            status = "CONFIGURED"
            note = "Credential and operator privacy allowlist are present; connectivity is not verified."
        providers.append({
            "provider": name,
            "status": status,
            "enabled": enabled,
            "terms_approved": terms_approved,
            "credential_configured": configured,
            "note": note,
        })
    return {
        "enabled": integration_enabled,
        "providers": providers,
        "domain_allowlist_configured": bool(_allowed_registered_domains()),
        "allowlisted_domain_count": len(_allowed_registered_domains()),
        "note": "Configuration does not establish connectivity or URL safety. No-match is not a safety guarantee.",
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _provider_result(
    provider: str,
    status: str,
    verdict: str = "UNKNOWN",
    *,
    evidence: list | None = None,
    timestamp: str | None = None,
    latency_ms: float | None = None,
    cache_status: str = "NOT_USED",
    error: dict | None = None,
) -> dict:
    lookup_timestamp = timestamp
    if lookup_timestamp is None and status not in {"NOT_CONFIGURED", "RATE_LIMITED"}:
        if not (error and error.get("code") == "privacy_policy"):
            lookup_timestamp = _utc_now()
    return {
        "provider": provider,
        "lookup_status": status,
        "verdict": verdict,
        "evidence_details": evidence or [],
        "lookup_timestamp": lookup_timestamp,
        "response_latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
        "cache_status": cache_status,
        "error_information": error,
    }


def _safe_url_key(url: str) -> str:
    return hmac.new(_THREAT_CACHE_KEY, url.encode("utf-8"), hashlib.sha256).hexdigest()


async def _cached_result(provider: str, url_key: str) -> dict | None:
    with _THREAT_STATE_LOCK:
        item = _THREAT_CACHE.get((provider, url_key))
        if item is None:
            return None
        if time.monotonic() >= item["expires_at"]:
            del _THREAT_CACHE[(provider, url_key)]
            return None
        cached = dict(item["result"])
        cached["evidence_details"] = list(item["result"]["evidence_details"])
        cached["cache_status"] = "CACHED"
        return cached


async def _reserve_provider_call(provider: str) -> bool:
    limit = _environment_integer(
        "THREAT_INTEL_MAX_REQUESTS_PER_MINUTE",
        _THREAT_RATE_LIMIT_PER_MINUTE,
        1,
        120,
    )
    now = time.monotonic()
    with _THREAT_STATE_LOCK:
        calls = [stamp for stamp in _THREAT_CALLS.get(provider, []) if now - stamp < 60]
        if len(calls) >= limit:
            _THREAT_CALLS[provider] = calls
            return False
        calls.append(now)
        _THREAT_CALLS[provider] = calls
        return True


def _cache_ttl(provider: str) -> int:
    env_name = f"THREAT_INTEL_{provider.upper().replace(' ', '_')}_CACHE_TTL_SECONDS"
    return _environment_integer(env_name, _PROVIDER_CACHE_TTLS[provider], 0, 86400)


def _effective_cache_ttl(provider: str, response_data: dict) -> int:
    ttl = _cache_ttl(provider)
    if provider != "Google Web Risk":
        return ttl
    threat = response_data.get("threat")
    expire_time = threat.get("expireTime") if isinstance(threat, dict) else None
    if not expire_time:
        return ttl
    try:
        expires_at = datetime.fromisoformat(expire_time.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return ttl
    remaining = max(0, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
    return min(ttl, remaining)


async def _store_cached_result(provider: str, url_key: str, result: dict, ttl: int) -> None:
    if ttl <= 0 or result["lookup_status"] not in {"MALICIOUS", "SUSPICIOUS", "NO_MATCH"}:
        return
    with _THREAT_STATE_LOCK:
        if len(_THREAT_CACHE) >= 4096:
            oldest_key = min(_THREAT_CACHE, key=lambda key: _THREAT_CACHE[key]["expires_at"])
            del _THREAT_CACHE[oldest_key]
        _THREAT_CACHE[(provider, url_key)] = {
            "result": result,
            "expires_at": time.monotonic() + ttl,
        }


async def _request_provider(
    provider: str,
    url: str,
    credential: str,
    url_key: str,
) -> dict:
    cached = await _cached_result(provider, url_key)
    if cached is not None:
        return cached

    if not await _reserve_provider_call(provider):
        return _provider_result(
            provider,
            "RATE_LIMITED",
            error={"code": "local_rate_limit", "message": "The configured local provider request limit was reached."},
        )

    started = time.perf_counter()
    timestamp = _utc_now()
    try:
        response_data = None
        response_status = None
        for attempt in range(_THREAT_MAX_RETRIES + 1):
            try:
                async with httpx.AsyncClient(
                    timeout=_THREAT_TIMEOUT_SECONDS,
                    follow_redirects=False,
                ) as client:
                    response_status, response_data = await _send_provider_request(
                        client,
                        provider,
                        url,
                        credential,
                    )
                if response_status < 500 or attempt >= _THREAT_MAX_RETRIES:
                    break
                await asyncio.sleep(0.1 * (attempt + 1))
            except (httpx.TimeoutException, TimeoutError):
                if attempt >= _THREAT_MAX_RETRIES:
                    raise
                await asyncio.sleep(0.1 * (attempt + 1))
            except httpx.RequestError:
                if attempt >= _THREAT_MAX_RETRIES:
                    raise
                await asyncio.sleep(0.1 * (attempt + 1))

        latency_ms = (time.perf_counter() - started) * 1000
        if (
            response_status == 404
            and provider == "VirusTotal"
            and response_data.get("error", {}).get("code") == "NotFoundError"
        ):
            result = _provider_result(
                provider,
                "NO_MATCH",
                "NO_MATCH",
                timestamp=timestamp,
                latency_ms=latency_ms,
            )
            await _store_cached_result(provider, url_key, result, _cache_ttl(provider))
            return result
        if response_status == 404 and provider == "VirusTotal":
            return _provider_result(
                provider,
                "ERROR",
                timestamp=timestamp,
                latency_ms=latency_ms,
                error={"code": "unexpected_not_found", "message": "VirusTotal returned an unexpected not-found response."},
            )
        if response_status in {429, 509}:
            return _provider_result(
                provider,
                "RATE_LIMITED",
                timestamp=timestamp,
                latency_ms=latency_ms,
                error={"code": f"http_{response_status}", "message": "The provider rate limit was reached."},
            )
        if response_status in {401, 403}:
            return _provider_result(
                provider,
                "ERROR",
                timestamp=timestamp,
                latency_ms=latency_ms,
                error={"code": "invalid_credentials_or_entitlement", "message": "Provider authorization failed; verify backend credentials and account access."},
            )
        if provider == "URLhaus" and response_status == 200:
            query_status = response_data.get("query_status")
            if query_status in {"auth_error", "invalid_auth_key", "invalid_key"}:
                return _provider_result(
                    provider,
                    "ERROR",
                    timestamp=timestamp,
                    latency_ms=latency_ms,
                    error={"code": "invalid_credentials", "message": "URLhaus rejected the configured Auth-Key."},
                )
            if query_status in {"rate_limit_exceeded", "rate_limited"}:
                return _provider_result(
                    provider,
                    "RATE_LIMITED",
                    timestamp=timestamp,
                    latency_ms=latency_ms,
                    error={"code": "provider_rate_limit", "message": "URLhaus reported a rate limit."},
                )
        if response_status is None or response_status >= 500:
            return _provider_result(
                provider,
                "UNAVAILABLE",
                timestamp=timestamp,
                latency_ms=latency_ms,
                error={"code": "provider_unavailable", "message": "The provider is temporarily unavailable."},
            )
        if response_status < 200 or response_status >= 300:
            return _provider_result(
                provider,
                "ERROR",
                timestamp=timestamp,
                latency_ms=latency_ms,
                error={"code": f"http_{response_status}", "message": "The provider rejected the lookup request."},
            )

        result = _interpret_provider_response(provider, response_data, timestamp, latency_ms)
        if result["lookup_status"] in {"MALICIOUS", "SUSPICIOUS", "NO_MATCH"}:
            await _store_cached_result(
                provider,
                url_key,
                result,
                _effective_cache_ttl(provider, response_data),
            )
        return result
    except (httpx.TimeoutException, TimeoutError):
        return _provider_result(
            provider,
            "TIMEOUT",
            timestamp=timestamp,
            latency_ms=(time.perf_counter() - started) * 1000,
            error={"code": "request_timeout", "message": "The provider request timed out."},
        )
    except httpx.RequestError:
        return _provider_result(
            provider,
            "UNAVAILABLE",
            timestamp=timestamp,
            latency_ms=(time.perf_counter() - started) * 1000,
            error={"code": "transport_error", "message": "The provider could not be reached."},
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return _provider_result(
            provider,
            "ERROR",
            timestamp=timestamp,
            latency_ms=(time.perf_counter() - started) * 1000,
            error={"code": "malformed_response", "message": "The provider returned an invalid response."},
        )
    except Exception as exc:
        logger.warning(
            "Threat-intelligence lookup failed for %s (%s).",
            provider,
            type(exc).__name__,
        )
        return _provider_result(
            provider,
            "ERROR",
            timestamp=timestamp,
            latency_ms=(time.perf_counter() - started) * 1000,
            error={"code": "unexpected_error", "message": f"Provider lookup failed ({type(exc).__name__})."},
        )


async def _send_provider_request(client, provider: str, url: str, credential: str):
    if provider == "VirusTotal":
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        response = await client.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": credential},
        )
    elif provider == "Google Web Risk":
        response = await client.get(
            "https://webrisk.googleapis.com/v1/uris:search",
            params={
                "threatTypes": "SOCIAL_ENGINEERING",
                "uri": url,
                "key": credential,
            },
        )
    elif provider == "PhishTank":
        response = await client.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={"url": url, "format": "json", "app_key": credential},
            headers={"User-Agent": "PhishGuardAI/1.0 threat-intelligence-check"},
        )
    elif provider == "URLhaus":
        response = await client.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url, "Auth-Key": credential},
        )
    else:
        raise ValueError("Unsupported threat intelligence provider.")
    if 200 <= response.status_code < 300 or (provider == "VirusTotal" and response.status_code == 404):
        return response.status_code, response.json()
    return response.status_code, {}


def _interpret_provider_response(provider: str, data: dict, timestamp: str, latency_ms: float) -> dict:
    evidence = []
    status = "NO_MATCH"
    verdict = "NO_MATCH"
    if provider == "VirusTotal":
        if data.get("error", {}).get("code") == "NotFoundError":
            pass
        else:
            stats = data["data"]["attributes"]["last_analysis_stats"]
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            if malicious > 0:
                status = verdict = "MALICIOUS"
                evidence.append({"type": "vendor_detection", "count": malicious, "category": "malicious"})
            elif suspicious > 0:
                status = verdict = "SUSPICIOUS"
                evidence.append({"type": "vendor_detection", "count": suspicious, "category": "suspicious"})
    elif provider == "Google Web Risk":
        threat = data.get("threat")
        if threat is not None:
            threat_types = threat.get("threatTypes")
            if not isinstance(threat_types, list) or not threat_types:
                raise ValueError("Missing Web Risk threat types.")
            if "SOCIAL_ENGINEERING" in threat_types:
                status = verdict = "MALICIOUS"
                evidence.append({"type": "threat_list_match", "category": "SOCIAL_ENGINEERING"})
            else:
                status = verdict = "SUSPICIOUS"
                evidence.append({"type": "threat_list_match", "category": "other"})
    elif provider == "PhishTank":
        result = data["results"]
        if not isinstance(result, dict):
            raise TypeError("Invalid PhishTank results.")
        if _as_bool(result.get("in_database")):
            if _as_bool(result.get("verified")) and _as_bool(result.get("valid")):
                status = verdict = "MALICIOUS"
                evidence.append({"type": "verified_phishing_report", "category": "phishing"})
    elif provider == "URLhaus":
        query_status = data["query_status"]
        if query_status not in {"no_results", "online", "offline"}:
            raise ValueError("Unknown URLhaus query status.")
        if query_status in {"online", "offline"}:
            status = verdict = "SUSPICIOUS"
            tags = data.get("tags") or []
            if not isinstance(tags, list):
                raise TypeError("Invalid URLhaus tags.")
            evidence.append({
                "type": "malware_url_database_match",
                "category": "malware_distribution",
                "activity": query_status,
                "tags": [str(tag)[:80] for tag in tags[:10]],
            })
    else:
        raise ValueError("Unsupported threat intelligence provider.")

    return _provider_result(
        provider,
        status,
        verdict,
        evidence=evidence,
        timestamp=timestamp,
        latency_ms=latency_ms,
    )


def _as_bool(value) -> bool:
    if value in {True, "true", "True", "y", "yes", 1, "1"}:
        return True
    if value in {False, "false", "False", "n", "no", 0, "0", None}:
        return False
    raise ValueError("Invalid boolean response value.")


def _aggregate_threat_results(providers: list[dict], privacy_blocked: bool = False) -> dict:
    configured_statuses = {"MALICIOUS", "SUSPICIOUS", "NO_MATCH"}
    successful = [item for item in providers if item["lookup_status"] in configured_statuses]
    malicious_names = [item["provider"] for item in successful if item["verdict"] == "MALICIOUS"]
    suspicious_names = [item["provider"] for item in successful if item["verdict"] == "SUSPICIOUS"]
    negative_names = [item["provider"] for item in successful if item["verdict"] == "NO_MATCH"]
    disagreement = bool((malicious_names or suspicious_names) and negative_names)
    if malicious_names:
        verdict = "MALICIOUS"
    elif suspicious_names:
        verdict = "SUSPICIOUS"
    elif successful:
        verdict = "NO_MATCH"
    else:
        verdict = None

    if successful:
        status = "completed"
    elif privacy_blocked:
        status = "unavailable"
    elif providers and all(item["lookup_status"] in {"NOT_CONFIGURED", "DISABLED"} for item in providers):
        status = "disabled" if any(item["lookup_status"] == "DISABLED" for item in providers) else "unavailable"
    elif any(item["lookup_status"] == "RATE_LIMITED" for item in providers):
        status = "rate_limited"
    elif any(item["lookup_status"] == "TIMEOUT" for item in providers):
        status = "timeout"
    elif any(item["lookup_status"] == "UNAVAILABLE" for item in providers):
        status = "unavailable"
    else:
        status = "failed"

    evidence = [
        {"provider": item["provider"], **detail}
        for item in successful
        for detail in item["evidence_details"]
    ]
    checked_times = [
        item["lookup_timestamp"]
        for item in providers
        if item["lookup_timestamp"] is not None
    ]
    return {
        "confirmed_matches": [
            {"provider": name, "match": "Provider reported a phishing or malicious URL indicator."}
            for name in malicious_names
        ],
        "providers": providers,
        "status": status,
        "result": verdict,
        "evidence_coverage": {
            "configured": sum(item["lookup_status"] != "NOT_CONFIGURED" for item in providers),
            "successful": len(successful),
            "total": len(providers),
        },
        "provider_disagreement": disagreement,
        "disagreement_details": {
            "malicious_or_suspicious": malicious_names + suspicious_names,
            "no_match": negative_names,
        } if disagreement else None,
        "last_checked_at": max(checked_times) if checked_times else None,
        "evidence_details": evidence,
        "note": (
            "A no-match result only means no listing was returned by the queried providers; it does not establish legitimacy."
            if successful
            else "No provider confirmed a result. Provider availability and errors are reported separately."
        ),
    }


async def threat_intelligence(validated: dict) -> dict:
    provider_results = {}
    privacy_block_code = _provider_privacy_block_code(validated)
    for provider, env_name in THREAT_INTELLIGENCE_PROVIDERS.items():
        credential = os.getenv(env_name, "").strip()
        if not credential:
            provider_results[provider] = _provider_result(
                provider,
                "NOT_CONFIGURED",
                error={"code": "missing_credential", "message": "No backend credential is configured."},
            )
        elif not _is_enabled(os.getenv("PHISHGUARD_THREAT_INTEL_ENABLED")):
            provider_results[provider] = _provider_result(
                provider,
                "DISABLED",
                error={
                    "code": "lookups_disabled",
                    "message": "External threat-intelligence requests are disabled by backend policy.",
                },
            )
        elif not _provider_terms_approved(provider):
            provider_results[provider] = _provider_result(
                provider,
                "DISABLED",
                error={
                    "code": "terms_review_required",
                    "message": "Provider usage terms or commercial entitlement require operator approval.",
                },
            )
        elif privacy_block_code:
            provider_results[provider] = _provider_result(
                provider,
                "UNAVAILABLE",
                error={
                    "code": privacy_block_code,
                    "message": _privacy_block_message(privacy_block_code),
                },
            )

    if privacy_block_code:
        providers = [provider_results[name] for name in THREAT_INTELLIGENCE_PROVIDERS]
        return _aggregate_threat_results(providers, privacy_blocked=True)

    lookup_url = _provider_lookup_url(validated)
    url_key = _safe_url_key(lookup_url)
    configured = [
        (provider, os.getenv(env_name, "").strip())
        for provider, env_name in THREAT_INTELLIGENCE_PROVIDERS.items()
        if os.getenv(env_name, "").strip()
        and _is_enabled(os.getenv("PHISHGUARD_THREAT_INTEL_ENABLED"))
        and _provider_terms_approved(provider)
    ]
    results = await asyncio.gather(*(
        _request_provider(provider, lookup_url, credential, url_key)
        for provider, credential in configured
    ))
    provider_results.update({result["provider"]: result for result in results})
    providers = [provider_results[name] for name in THREAT_INTELLIGENCE_PROVIDERS]
    return _aggregate_threat_results(providers)


def _url_may_contain_secrets(url: str, query: str = "") -> bool:
    parts = urlsplit(url)
    if query or parts.query:
        return True
    hostname = parts.hostname or ""
    if any(len(label) >= 24 and _looks_like_opaque_token(label) for label in hostname.split(".")):
        return True
    path = unquote(parts.path)
    if any(token in path.lower() for token in ("access_token", "auth_token", "/auth/", "password", "passwd", "secret", "sessionid", "reset_token", "api_key")):
        return True
    return any(len(segment) >= 24 and _looks_like_opaque_token(segment) for segment in path.split("/"))


def _provider_privacy_block_code(validated: dict) -> str | None:
    url = validated.get("sanitized", "")
    query = validated.get("query", "")
    if _url_may_contain_secrets(url, query):
        return "privacy_policy"
    parts = urlsplit(url)
    if parts.username or parts.password:
        return "embedded_credentials_blocked"
    if parts.path not in {"", "/"}:
        return "path_blocked_for_privacy"
    hostname = (validated.get("hostname") or parts.hostname or "").rstrip(".").lower()
    registered_domain = (validated.get("registered_domain") or "").rstrip(".").lower()
    if not hostname or not registered_domain:
        return "invalid_host_blocked"
    if registered_domain not in _allowed_registered_domains():
        return "registered_domain_blocked"
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None:
        return "ip_address_blocked"
    if hostname not in {registered_domain, f"www.{registered_domain}"}:
        return "subdomain_blocked_for_privacy"
    if _domain_may_contain_personal_data(registered_domain):
        return "possible_personal_data_blocked"
    return None


def _domain_may_contain_personal_data(domain: str) -> bool:
    labels = domain.split(".")
    return any(
        "@" in label
        or any(len(run) >= 7 for run in re.findall(r"\d+", label))
        or (len(label) >= 24 and _looks_like_opaque_token(label))
        for label in labels
    )


def _privacy_block_message(code: str) -> str:
    messages = {
        "privacy_policy": "Lookup was blocked because the URL may contain a query token or other sensitive value.",
        "embedded_credentials_blocked": "Lookup was blocked because URL credentials must not be sent to a provider.",
        "path_blocked_for_privacy": "Lookup was blocked because URL path data may contain personal or sensitive information.",
        "ip_address_blocked": "Lookup was blocked because IP-literal destinations are not sent to providers.",
        "subdomain_blocked_for_privacy": "Lookup was blocked because subdomain labels may contain identifiers.",
        "possible_personal_data_blocked": "Lookup was blocked because the registered domain resembles an identifier or token.",
        "invalid_host_blocked": "Lookup was blocked because a safe registered-domain lookup could not be constructed.",
        "registered_domain_blocked": "Lookup was blocked because the registered domain is not on the operator-approved external lookup allowlist.",
    }
    return messages.get(code, "Lookup was blocked by the URL privacy policy.")


def _provider_lookup_url(validated: dict) -> str:
    return f"{validated['scheme']}://{validated['registered_domain']}/"


def _looks_like_opaque_token(value: str) -> bool:
    alphabet = set(value)
    return len(alphabet) >= 12 and len(alphabet) / len(value) >= 0.35 and any(char.isdigit() for char in value)


async def dns_intelligence(hostname: str) -> dict:
    try:
        addresses = sorted({
            ipaddress.ip_address(item[4][0].split("%")[0]).compressed
            for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        })
        if not addresses:
            return {"status": "failed", "addresses": [], "note": "DNS lookup returned no addresses."}
        if any(not ipaddress.ip_address(address).is_global for address in addresses):
            return {
                "status": "failed",
                "addresses": [],
                "note": "DNS lookup resolved to a blocked private or local address.",
            }
        return {"status": "completed", "addresses": addresses, "note": "DNS resolution completed."}
    except Exception as exc:
        return {"status": "failed", "addresses": [], "note": f"DNS lookup failed: {type(exc).__name__}"}


async def rdap_intelligence(registered_domain: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            response = await client.get(f"https://rdap.org/domain/{registered_domain}")
            if response.status_code == 404:
                return {"status": "failed", "registration": "Unavailable", "note": "RDAP returned no registration record."}
            response.raise_for_status()
            data = response.json()
            events = data.get("events", [])
            created = next((item.get("eventDate") for item in events if item.get("eventAction") in {"registration", "registered"}), None)
            expiration = next((item.get("eventDate") for item in events if item.get("eventAction") in {"expiration", "expired"}), None)
            return {"status": "completed", "registration": "Available", "registered_at": created, "expires_at": expiration, "note": "RDAP registration metadata retrieved."}
    except Exception as exc:
        return {"status": "failed", "registration": "Unavailable", "note": f"RDAP lookup unavailable: {type(exc).__name__}"}


async def certificate_intelligence(
    hostname: str,
    scheme: str,
    port: int = 443,
    resolved_addresses: list[str] | None = None,
) -> dict:
    if scheme != "https":
        return {"status": "not_applicable", "valid": False, "note": "TLS certificate is not applicable because the URL uses HTTP."}
    try:
        if port != 443:
            return {
                "status": "not_applicable",
                "valid": None,
                "hostname_match": None,
                "expires_at": None,
                "note": "TLS inspection is limited to the standard HTTPS port.",
            }
        resolved_ips = sorted(set(resolved_addresses or []))
        if not resolved_ips:
            return {
                "status": "failed",
                "valid": None,
                "hostname_match": None,
                "expires_at": None,
                "note": "TLS inspection was skipped because public DNS resolution was unavailable.",
            }
        for resolved_ip in resolved_ips:
            address = ipaddress.ip_address(resolved_ip)
            if not address.is_global:
                return {"status": "failed", "valid": None, "hostname_match": None, "expires_at": None, "note": "TLS target resolved to a blocked private or local address."}
        context = ssl.create_default_context()
        last_error = None
        certificate = None
        for resolved_ip in resolved_ips:
            try:
                raw_socket = socket.create_connection((resolved_ip, 443), timeout=4)
                with context.wrap_socket(raw_socket, server_hostname=hostname) as secure:
                    secure.settimeout(4)
                    certificate = secure.getpeercert()
                    if certificate:
                        break
            except ssl.SSLCertVerificationError as exc:
                return {
                    "status": "completed",
                    "valid": False,
                    "hostname_match": None,
                    "expires_at": None,
                    "verification_error": type(exc).__name__,
                    "note": "The TLS certificate failed chain or hostname verification.",
                }
            except Exception as exc:
                last_error = exc
        if certificate is None:
            raise last_error or RuntimeError("TLS certificate inspection failed.")
        if "notAfter" not in certificate:
            return {"status": "failed", "valid": None, "hostname_match": None, "expires_at": None, "note": "The TLS certificate did not expose an expiration date."}
        not_after = ssl.cert_time_to_seconds(certificate["notAfter"])
        return {
            "status": "completed",
            "valid": True,
            "hostname_match": True,
            "expires_at": datetime.fromtimestamp(not_after, timezone.utc).isoformat(),
            "note": "TLS certificate chain and expiry were inspected against the pinned resolved address.",
        }
    except Exception as exc:
        return {"status": "failed", "valid": None, "hostname_match": None, "expires_at": None, "note": f"TLS inspection unavailable: {type(exc).__name__}"}


def brand_intelligence(validated: dict, features: dict) -> dict:
    candidates = []
    hostname = validated["hostname"]
    registered = validated["registered_domain"]
    for item in features["brand_impersonation"]:
        legitimate = item["legitimate_domains"]
        candidates.append({
            "brand": item["brand"],
            "registered_domain": registered,
            "legitimate_domains": legitimate,
            "distance": item["distance"],
            "note": "The registered domain does not exactly match a configured legitimate domain.",
        })
    return {"impersonation_candidates": candidates, "status": "completed" if candidates else "no_match"}
