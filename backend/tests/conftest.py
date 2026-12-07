import ipaddress
import os
import socket
import tempfile
from pathlib import Path

import pytest
import tldextract


_TEST_DIRECTORY = tempfile.TemporaryDirectory(prefix="phishguard-backend-tests-")
_TEST_ROOT = Path(_TEST_DIRECTORY.name)
os.environ["DATABASE_PATH"] = str(_TEST_ROOT / "database" / "scans.sqlite3")
os.environ["PHISHGUARD_MODEL_DIR"] = str(_TEST_ROOT / "models")
os.environ["PHISHGUARD_API_KEY"] = "isolated-test-api-key"


@pytest.fixture(autouse=True)
def isolate_backend_services(monkeypatch):
    import backend.main as main
    import backend.api.routes as routes
    import backend.security.url_validator as url_validator
    import httpx

    network_attempts = []
    database, _ml_service = main.app.state.get_services()
    database.clear()
    main.app.state.rate_limit.clear()
    local_tld_extractor = tldextract.TLDExtract(suffix_list_urls=())

    async def dns_intelligence(_hostname):
        return {
            "status": "completed",
            "addresses": ["93.184.216.34"],
            "note": "Mock DNS check.",
        }

    async def rdap_intelligence(_domain):
        return {
            "status": "completed",
            "registration": "Available",
            "note": "Mock RDAP check.",
        }

    async def certificate_intelligence(_hostname, scheme, **_kwargs):
        if scheme != "https":
            return {"status": "not_applicable", "valid": False, "note": "HTTP has no TLS check."}
        return {
            "status": "completed",
            "valid": True,
            "hostname_match": True,
            "note": "Mock TLS check.",
        }

    async def threat_intelligence(_validated):
        return {
            "confirmed_matches": [],
            "providers": [
                {
                    "provider": name,
                    "lookup_status": "NOT_CONFIGURED",
                    "verdict": "UNKNOWN",
                    "evidence_details": [],
                    "lookup_timestamp": None,
                    "response_latency_ms": None,
                    "cache_status": "NOT_USED",
                    "error_information": {"code": "missing_credential", "message": "Mock provider unavailable."},
                }
                for name in ("VirusTotal", "Google Web Risk", "PhishTank", "URLhaus")
            ],
            "status": "unavailable",
            "result": None,
            "evidence_coverage": {"configured": 0, "successful": 0, "total": 4},
            "provider_disagreement": False,
            "last_checked_at": None,
            "note": "Threat intelligence providers are mocked as unavailable.",
        }

    def getaddrinfo(host, port, *args, **kwargs):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = ipaddress.ip_address("93.184.216.34")
        if address.version == 6:
            sockaddr = (str(address), port, 0, 0)
            family = socket.AF_INET6
        else:
            sockaddr = (str(address), port)
            family = socket.AF_INET
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]

    def block_network(operation):
        def blocked(*_args, **_kwargs):
            network_attempts.append(operation)
            raise AssertionError(f"Unexpected external network operation: {operation}")
        return blocked

    class NetworkDisabledAsyncClient:
        def __init__(self, *_args, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def get(self, *_args, **_kwargs):
            network_attempts.append("httpx.AsyncClient.get")
            raise AssertionError("Unexpected external HTTP GET.")

        async def post(self, *_args, **_kwargs):
            network_attempts.append("httpx.AsyncClient.post")
            raise AssertionError("Unexpected external HTTP POST.")

    monkeypatch.setattr(routes, "dns_intelligence", dns_intelligence)
    monkeypatch.setattr(routes, "rdap_intelligence", rdap_intelligence)
    monkeypatch.setattr(routes, "certificate_intelligence", certificate_intelligence)
    monkeypatch.setattr(routes, "threat_intelligence", threat_intelligence)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", block_network("socket.create_connection"))
    monkeypatch.setattr(httpx, "AsyncClient", NetworkDisabledAsyncClient)
    monkeypatch.setattr(url_validator, "_LOCAL_EXTRACTOR", local_tld_extractor)
    main.app.state.network_attempts = network_attempts

    yield

    assert network_attempts == []
