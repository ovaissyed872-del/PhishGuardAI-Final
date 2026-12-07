import math
import ipaddress
from collections import Counter
from urllib.parse import unquote


SUSPICIOUS_WORDS = ("login", "verify", "account", "update", "secure", "bank", "payment", "password", "confirm", "wallet", "signin", "ebay")
BRANDS = {
    "google": ("google.com", "accounts.google.com"),
    "microsoft": ("microsoft.com", "microsoft365.com"),
    "amazon": ("amazon.com", "amazon.in"),
    "paypal": ("paypal.com",),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com",),
    "github": ("github.com",),
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


INFERENCE_FEATURE_NAMES = (
    "url_length",
    "hostname_length",
    "subdomain_count",
    "uses_ip",
    "excessive_hyphens",
    "url_encoded",
    "punycode",
    "unicode_impersonation",
    "suspicious_path",
    "suspicious_query",
    "uses_https",
    "url_entropy",
)


def inference_feature_vector(features: dict) -> list[float]:
    vector = [float(features[name]) for name in INFERENCE_FEATURE_NAMES]
    if not all(math.isfinite(value) for value in vector):
        raise ValueError("Model input features must be finite numeric values.")
    return vector


def levenshtein(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(current[-1] + 1, previous[j] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def extract_features(validated: dict) -> dict:
    url = validated["original"]
    hostname = validated["hostname"]
    path = validated["path"].lower()
    query = validated["query"].lower()
    combined = f"{hostname}/{path}?{query}".lower()
    decoded = unquote(combined)
    subdomain_count = len([item for item in validated["subdomain"].split(".") if item]) if validated["subdomain"] else 0
    suspicious_hits = [word for word in SUSPICIOUS_WORDS if word in combined]
    brand_hits = []
    brand_details = []
    for brand, legitimate_domains in BRANDS.items():
        if brand in hostname:
            brand_hits.append(brand)
        best_distance = min((levenshtein(validated["domain"], legit.split(".")[0]) for legit in legitimate_domains), default=99)
        registered_matches_legitimate = validated["registered_domain"] in legitimate_domains
        if (brand in hostname and not registered_matches_legitimate) or (brand not in hostname and best_distance <= 2):
            brand_details.append({"brand": brand, "distance": best_distance, "legitimate_domains": list(legitimate_domains)})

    try:
        ipaddress.ip_address(hostname)
        uses_ip = True
    except ValueError:
        uses_ip = False

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "subdomain_count": subdomain_count,
        "registered_domain": validated["registered_domain"],
        "domain_extension": validated["suffix"],
        "uses_ip": uses_ip,
        "suspicious_keywords": suspicious_hits,
        "excessive_hyphens": hostname.count("-") >= 3,
        "hyphen_count": hostname.count("-"),
        "unusual_character_count": sum(not (char.isalnum() or char in ".-_~:/?&=%") for char in url),
        "url_encoded": "%" in url,
        "punycode": "xn--" in hostname,
        "unicode_impersonation": any(ord(char) > 127 for char in url),
        "embedded_credentials": bool(validated.get("embedded_credentials")),
        "misleading_domain_structure": subdomain_count >= 2 and any(word in validated["subdomain"].lower() for word in ("login", "secure", "verify", "account")),
        "suspicious_path": any(word in path for word in ("login", "verify", "update", "password", "payment", "signin")),
        "suspicious_query": any(word in query for word in ("token", "password", "verify", "credential", "redirect")),
        "uses_https": validated["scheme"] == "https",
        "brand_hits": brand_hits,
        "brand_impersonation": brand_details,
        "url_entropy": round(shannon_entropy(hostname), 3),
        "domain_name_similarity": [
            {"brand": item["brand"], "similarity": round(max(0, 1 - item["distance"] / max(len(validated["domain"]), 1)), 3)}
            for item in brand_details
        ],
        "decoded_url_length": len(decoded),
    }
