import ipaddress
import socket
import re
from urllib.parse import urlsplit, urlunsplit
import tldextract


class URLValidationError(ValueError):
    pass


_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".invalid", ".example")
_LOCAL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def validate_url(raw_url: str) -> dict:
    if not isinstance(raw_url, str) or len(raw_url.strip()) > 2048:
        raise URLValidationError("URL must be a string of at most 2048 characters.")
    raw_url = raw_url.strip()
    if "\\" in raw_url or any(ord(char) < 32 or ord(char) == 127 for char in raw_url):
        raise URLValidationError("The URL contains invalid characters.")
    try:
        parts = urlsplit(raw_url)
    except Exception as exc:
        raise URLValidationError("The URL is malformed.") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise URLValidationError("Only HTTP and HTTPS URLs are accepted.")
    if not parts.hostname:
        raise URLValidationError("The URL hostname is missing.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise URLValidationError("URLs containing embedded credentials are not accepted.")
    if any(char.isspace() for char in raw_url):
        raise URLValidationError("The URL contains whitespace.")

    try:
        port = parts.port
    except ValueError as exc:
        raise URLValidationError("The URL port must be a number between 1 and 65535.") from exc
    if port == 0:
        raise URLValidationError("The URL port must be a number between 1 and 65535.")

    try:
        hostname = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("The hostname is invalid.") from exc
    if "%" in hostname or len(hostname) > 253:
        raise URLValidationError("The hostname is too long.")
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None
    if ip is not None and not ip.is_global:
        raise URLValidationError("Private, reserved, loopback, and link-local IP addresses are blocked.")

    if ip is not None:
        registered_domain = hostname
        domain = hostname
        suffix = ""
        subdomain = ""
    else:
        if hostname == "localhost" or hostname.endswith(_BLOCKED_SUFFIXES):
            raise URLValidationError("Local and reserved hostnames are not accepted.")
        if any(not _DNS_LABEL.fullmatch(label) for label in hostname.split(".")):
            raise URLValidationError("The hostname is invalid.")
        extracted = _LOCAL_EXTRACTOR(hostname)
        if not extracted.domain or not extracted.suffix:
            raise URLValidationError("A public registered domain could not be identified.")
        registered_domain = f"{extracted.domain}.{extracted.suffix}"
        domain = extracted.domain
        suffix = extracted.suffix
        subdomain = extracted.subdomain

    if ip is not None:
        resolved_addresses = [ip.compressed]
    else:
        resolved_addresses = []
        try:
            addresses = socket.getaddrinfo(
                hostname,
                port or (443 if scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror:
            addresses = []
        for _family, _socktype, _proto, _canonname, sockaddr in addresses:
            try:
                address = ipaddress.ip_address(sockaddr[0].split("%")[0])
            except (IndexError, ValueError) as exc:
                raise URLValidationError("The hostname resolved to an invalid address.") from exc
            if not address.is_global:
                raise URLValidationError("The hostname resolves to a blocked private or local address.")
            resolved_addresses.append(address.compressed)

    if ip is not None and ip.version == 6:
        netloc = f"[{hostname}]"
    else:
        netloc = hostname
    if port is not None:
        netloc = f"{netloc}:{port}"

    sanitized = urlunsplit((scheme, netloc, "/", "", ""))
    return {
        "original": raw_url,
        "sanitized": sanitized,
        "scheme": scheme,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "domain": domain,
        "suffix": suffix,
        "subdomain": subdomain,
        "port": port,
        "is_ip_literal": ip is not None,
        "resolved_addresses": sorted(set(resolved_addresses)),
        "path": parts.path,
        "query": parts.query,
        "embedded_credentials": "@" in parts.netloc,
    }
