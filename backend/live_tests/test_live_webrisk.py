import os

import httpx
import pytest


LIVE_APPROVED = (
    os.getenv("PHISHGUARD_ENABLE_LIVE_THREAT_TESTS") == "1"
    and os.getenv("PHISHGUARD_LIVE_TEST_APPROVED") == "1"
    and os.getenv("PHISHGUARD_THREAT_INTEL_ENABLED", "").lower() in {"1", "true", "yes", "on"}
    and bool(os.getenv("GOOGLE_WEBRISK_API_KEY", "").strip())
)
DOCUMENTED_MALWARE_TEST_URI = "http://testsafebrowsing.appspot.com/s/malware.html"

pytestmark = pytest.mark.skipif(
    not LIVE_APPROVED,
    reason="Requires explicit live-test approval, integration enablement, and a Google Web Risk API key.",
)


@pytest.mark.asyncio
async def test_google_webrisk_matches_its_documented_malware_test_uri():
    key = os.getenv("GOOGLE_WEBRISK_API_KEY", "").strip()
    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            response = await client.get(
                "https://webrisk.googleapis.com/v1/uris:search",
                params={
                    "threatTypes": "MALWARE",
                    "uri": DOCUMENTED_MALWARE_TEST_URI,
                    "key": key,
                },
            )
    except httpx.RequestError as exc:
        pytest.fail(f"Google Web Risk request failed ({type(exc).__name__}); request details omitted.")

    assert response.status_code == 200, "Google Web Risk did not accept the opted-in diagnostic request."
    try:
        data = response.json()
    except ValueError:
        pytest.fail("Google Web Risk returned a non-JSON response; response body omitted.")
    threat = data.get("threat")
    assert isinstance(threat, dict), "The documented Web Risk test URI was not reported as a threat."
    assert "MALWARE" in threat.get("threatTypes", []), "Web Risk did not return the documented MALWARE test result."
