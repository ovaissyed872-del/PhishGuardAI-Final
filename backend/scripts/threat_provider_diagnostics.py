import argparse
import asyncio
import json
import os
import time
from pathlib import Path

import httpx

from backend.services.intelligence import (
    THREAT_INTELLIGENCE_PROVIDERS,
    _allowed_registered_domains,
    _is_enabled,
    _provider_terms_approved,
)


GOOGLE_DOCUMENTED_TEST_URI = "http://testsafebrowsing.appspot.com/s/malware.html"


def _initial_provider_status(provider: str, key_name: str) -> dict:
    key_present = bool(os.getenv(key_name, "").strip())
    terms_approved = _provider_terms_approved(provider)
    globally_enabled = _is_enabled(os.getenv("PHISHGUARD_THREAT_INTEL_ENABLED"))
    if not key_present:
        config_status = "NOT_CONFIGURED"
    elif not terms_approved or not globally_enabled:
        config_status = "DISABLED"
    else:
        config_status = "CONFIGURED"

    limitations = {
        "VirusTotal": "No URL is submitted by diagnostics. Public API is prohibited for commercial products; private API entitlement must be approved. Official account-health probe was not verified.",
        "Google Web Risk": "Live probe uses only Google's documented malware test URI and MALWARE list; this is a provider lookup, not a browser visit.",
        "PhishTank": "No documented safe API health/test input was verified; live connectivity/authentication is not probed.",
        "URLhaus": "No documented safe API health/test input was verified; detailed API schema requires authenticated documentation access.",
    }
    return {
        "provider": provider,
        "configuration_status": config_status,
        "authentication_status": "NOT_TESTED",
        "api_connectivity": "NOT_TESTED",
        "response_latency_ms": None,
        "rate_limit_status": "NOT_TESTED",
        "error": None,
        "domain_allowlist_configured": bool(_allowed_registered_domains()),
        "allowlisted_domain_count": len(_allowed_registered_domains()),
        "limitations": limitations[provider],
    }


async def _probe_google_webrisk(api_key: str) -> dict:
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            response = await client.get(
                "https://webrisk.googleapis.com/v1/uris:search",
                params={
                    "threatTypes": "MALWARE",
                    "uri": GOOGLE_DOCUMENTED_TEST_URI,
                    "key": api_key,
                },
            )
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        if response.status_code == 429:
            return {
                "authentication_status": "UNKNOWN",
                "api_connectivity": "CONNECTED",
                "response_latency_ms": latency_ms,
                "rate_limit_status": "RATE_LIMITED",
                "error": {"code": "rate_limited", "message": "Google Web Risk returned HTTP 429."},
            }
        if response.status_code in {401, 403}:
            return {
                "authentication_status": "REJECTED_OR_NOT_ENTITLED",
                "api_connectivity": "CONNECTED",
                "response_latency_ms": latency_ms,
                "rate_limit_status": "NO_RATE_LIMIT_SIGNAL",
                "error": {"code": f"http_{response.status_code}", "message": "Google Web Risk rejected authentication or project access."},
            }
        if response.status_code != 200:
            return {
                "authentication_status": "UNKNOWN",
                "api_connectivity": "CONNECTED",
                "response_latency_ms": latency_ms,
                "rate_limit_status": "NO_RATE_LIMIT_SIGNAL",
                "error": {"code": f"http_{response.status_code}", "message": "Google Web Risk returned an unexpected HTTP status."},
            }
        data = response.json()
        threat = data.get("threat")
        if not isinstance(threat, dict) or not isinstance(threat.get("threatTypes"), list):
            raise ValueError("Malformed Web Risk test response.")
        if "MALWARE" not in threat["threatTypes"]:
            return {
                "authentication_status": "ACCEPTED",
                "api_connectivity": "CONNECTED",
                "response_latency_ms": latency_ms,
                "rate_limit_status": "NO_RATE_LIMIT_SIGNAL",
                "error": {
                    "code": "documented_test_indicator_missing",
                    "message": "The API accepted the request but did not return the documented malware test indicator.",
                },
            }
        return {
            "authentication_status": "ACCEPTED",
            "api_connectivity": "CONNECTED",
            "response_latency_ms": latency_ms,
            "rate_limit_status": "NO_RATE_LIMIT_SIGNAL",
            "error": None,
        }
    except (httpx.TimeoutException, TimeoutError):
        return {
            "authentication_status": "UNKNOWN",
            "api_connectivity": "TIMEOUT",
            "response_latency_ms": round((time.perf_counter() - started) * 1000, 2),
            "rate_limit_status": "NOT_INDICATED",
            "error": {"code": "timeout", "message": "Google Web Risk diagnostic timed out."},
        }
    except httpx.RequestError as exc:
        return {
            "authentication_status": "UNKNOWN",
            "api_connectivity": "UNAVAILABLE",
            "response_latency_ms": round((time.perf_counter() - started) * 1000, 2),
            "rate_limit_status": "NOT_INDICATED",
            "error": {"code": type(exc).__name__, "message": "Google Web Risk could not be reached."},
        }
    except (ValueError, json.JSONDecodeError):
        return {
            "authentication_status": "UNKNOWN",
            "api_connectivity": "CONNECTED",
            "response_latency_ms": round((time.perf_counter() - started) * 1000, 2),
            "rate_limit_status": "NOT_INDICATED",
            "error": {"code": "malformed_response", "message": "Google Web Risk returned an unexpected response."},
        }


async def collect_diagnostics(
    *,
    selected_providers: set[str] | None = None,
    live_requested: bool = False,
    confirmation_provided: bool = False,
) -> dict:
    providers = []
    live_authorized = (
        live_requested
        and confirmation_provided
        and _is_enabled(os.getenv("PHISHGUARD_ENABLE_LIVE_PROVIDER_DIAGNOSTICS"))
    )
    for provider, key_name in THREAT_INTELLIGENCE_PROVIDERS.items():
        if selected_providers and provider not in selected_providers:
            continue
        result = _initial_provider_status(provider, key_name)
        if result["configuration_status"] == "NOT_CONFIGURED":
            result["authentication_status"] = "MISSING_CREDENTIAL"
            result["api_connectivity"] = "NOT_TESTED"
        elif result["configuration_status"] == "DISABLED":
            result["api_connectivity"] = "NOT_TESTED"
            result["error"] = {"code": "provider_disabled", "message": "The provider is disabled by configuration or terms approval."}
        elif live_requested and not live_authorized:
            result["error"] = {
                "code": "explicit_approval_required",
                "message": "Live diagnostics require the dedicated opt-in environment flag and --confirm-live-requests.",
            }
        elif live_authorized and provider == "Google Web Risk":
            result.update(await _probe_google_webrisk(os.getenv(key_name, "").strip()))
        elif live_authorized:
            result["error"] = {
                "code": "no_verified_safe_probe",
                "message": "No official safe connectivity probe was verified; no request was made.",
            }
        providers.append(result)
    return {
        "live_requested": live_requested,
        "live_authorized": live_authorized,
        "providers": providers,
        "note": "No API keys, submitted URLs, response bodies, or request URLs are included in this report.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Report backend threat-provider configuration and safe diagnostic status.")
    parser.add_argument("--provider", choices=THREAT_INTELLIGENCE_PROVIDERS, action="append")
    parser.add_argument("--live", action="store_true", help="Request the documented Google Web Risk test URI if fully opted in.")
    parser.add_argument("--confirm-live-requests", action="store_true", help="Confirm that the provider diagnostic request is approved.")
    parser.add_argument("--env-file", type=Path, help="Optional explicitly selected backend env file to load.")
    args = parser.parse_args()

    if args.env_file:
        from dotenv import load_dotenv

        load_dotenv(args.env_file, override=False)

    report = asyncio.run(collect_diagnostics(
        selected_providers=set(args.provider) if args.provider else None,
        live_requested=args.live,
        confirmation_provided=args.confirm_live_requests,
    ))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
