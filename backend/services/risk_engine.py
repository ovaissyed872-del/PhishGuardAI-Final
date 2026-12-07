from backend.services.feature_extractor import BRANDS


MIN_LOW_RISK_EXTERNAL_CHECKS = 1


def _probability_text(probability: float) -> str:
    if probability >= 0.99995:
        return "at least 99.99%"
    return f"{probability:.2%}"


def verdict_for_score(score: int) -> str:
    if score <= 20:
        return "low"
    if score <= 40:
        return "moderate"
    if score <= 60:
        return "suspicious"
    if score <= 80:
        return "high"
    return "critical"


def _component(status: str, result: str | None = None, note: str = "") -> dict:
    allowed_statuses = {
        "completed",
        "unavailable",
        "failed",
        "skipped",
        "not_applicable",
        "rate_limited",
        "timeout",
    }
    normalized_status = status if status in allowed_statuses else "unavailable"
    return {"status": normalized_status, "result": result, "note": note}


def calculate_risk(
    validated: dict,
    feature: dict,
    domain_intel: dict,
    ml_result: dict,
    brand: dict,
    threat: dict,
) -> dict:
    score = 0
    evidence = []
    heuristic_score_before_ml = 0

    def add_evidence(points: int, title: str, severity: str, detail: str):
        nonlocal score
        if points:
            score += points
        if points or severity == "info":
            evidence.append({
                "title": title,
                "severity": severity,
                "contribution": points,
                "detail": detail,
            })

    add_evidence(18 if feature["uses_ip"] else 0, "IP address hostname", "high", "The hostname is a literal IP address.")
    add_evidence(18 if feature["embedded_credentials"] else 0, "Embedded URL credentials", "high", "The URL contains a username or password in the authority component.")
    add_evidence(12 if feature["punycode"] else 0, "Punycode hostname", "high", "Internationalized hostname punycode may obscure the destination.")
    add_evidence(10 if feature["unicode_impersonation"] else 0, "Unicode characters", "medium", "Unicode characters can be used for domain impersonation.")
    add_evidence(min(14, len(feature["suspicious_keywords"]) * 3), "Suspicious URL keywords", "medium", f"Detected: {', '.join(feature['suspicious_keywords'])}.")
    add_evidence(10 if feature["excessive_hyphens"] else 0, "Excessive hostname hyphens", "medium", f"Hostname contains {feature['hyphen_count']} hyphens.")
    add_evidence(8 if feature["misleading_domain_structure"] else 0, "Misleading subdomain structure", "medium", "Security terms occur in subdomains rather than as the registered domain.")
    add_evidence(7 if feature["suspicious_path"] else 0, "Suspicious path", "medium", "The path contains account, authentication, or payment-related terms.")
    add_evidence(6 if feature["suspicious_query"] else 0, "Sensitive query parameters", "medium", "The query contains verification or credential-related terms.")
    add_evidence(12 if not feature["uses_https"] else 0, "Unencrypted connection", "medium", "The URL uses HTTP rather than HTTPS.")
    certificate = domain_intel.get("certificate", {})
    tls_verification_failed = (
        validated.get("scheme") == "https"
        and certificate.get("status") == "completed"
        and certificate.get("valid") is False
    )
    add_evidence(
        10 if tls_verification_failed else 0,
        "TLS certificate verification failed",
        "medium",
        "The HTTPS certificate did not pass verification. This is a security concern, but does not by itself establish phishing.",
    )

    brand_matches = brand.get("impersonation_candidates", [])
    add_evidence(
        min(22, len(brand_matches) * 11),
        "Brand impersonation indicators",
        "high",
        "Potential brand similarity was detected." if brand_matches else "No brand impersonation pattern was detected.",
    )
    heuristic_score_before_ml = score
    providers = threat.get("providers", [])
    global_threat_status = str(threat.get("status", "")).lower()
    providers_authoritative = global_threat_status not in {"unavailable", "failed", "timeout", "rate_limited"}
    provider_signals = []
    for item in providers:
        lookup_status = item.get("lookup_status")
        if lookup_status is not None:
            signal = str(lookup_status).upper()
            provider_signals.append((item, signal if signal in {"MALICIOUS", "SUSPICIOUS", "NO_MATCH"} else None))
            continue
        legacy_status = str(item.get("status", "")).upper()
        if legacy_status in {"UNAVAILABLE", "NOT_CONFIGURED", "RATE_LIMITED", "TIMEOUT", "ERROR", "FAILED"}:
            provider_signals.append((item, None))
            continue
        if legacy_status == "MATCH":
            legacy_status = "MALICIOUS"
        if legacy_status not in {"MALICIOUS", "SUSPICIOUS", "NO_MATCH"}:
            legacy_status = str(item.get("verdict", "")).upper()
        provider_signals.append((item, legacy_status if legacy_status in {"MALICIOUS", "SUSPICIOUS", "NO_MATCH"} else None))
    malicious_providers = sorted({
        item.get("provider", "Unknown")
        for item, signal in provider_signals
        if providers_authoritative and signal == "MALICIOUS"
    })
    suspicious_providers = sorted({
        item.get("provider", "Unknown")
        for item, signal in provider_signals
        if providers_authoritative and signal == "SUSPICIOUS"
    })
    no_match_providers = sorted({
        item.get("provider", "Unknown")
        for item, signal in provider_signals
        if providers_authoritative and signal == "NO_MATCH"
    })
    legacy_matches = threat.get("confirmed_matches", [])
    if (
        legacy_matches
        and not providers
        and global_threat_status not in {"unavailable", "failed", "timeout", "rate_limited"}
        and not malicious_providers
    ):
        malicious_providers = sorted({
            item.get("provider", "Unknown")
            for item in legacy_matches
        })
    if malicious_providers:
        contribution = 45 if len(malicious_providers) == 1 else 65
        add_evidence(
            contribution,
            "Threat intelligence malicious match",
            "critical",
            "Provider(s) reporting a malicious or phishing match: "
            f"{', '.join(malicious_providers)}. Provider reports can be stale or incorrect; corroboration and other evidence remain relevant.",
        )
    elif suspicious_providers:
        add_evidence(
            20,
            "Threat intelligence suspicious match",
            "high",
            "Provider(s) reported a related suspicious indicator: "
            f"{', '.join(suspicious_providers)}. This includes malware URL listings and is not, by itself, a phishing classification.",
        )
    if (malicious_providers or suspicious_providers) and no_match_providers:
        evidence.append({
            "title": "Threat intelligence provider disagreement",
            "severity": "medium",
            "contribution": 0,
            "detail": (
                f"Positive evidence from {', '.join(malicious_providers + suspicious_providers)} "
                f"and no-match responses from {', '.join(no_match_providers)}. "
                "No-match responses do not establish that a URL is legitimate."
            ),
        })
    registered_domain = feature.get("registered_domain", validated.get("registered_domain", ""))
    known_legitimate_domain = any(
        registered_domain in legitimate_domains
        for legitimate_domains in BRANDS.values()
    )
    if known_legitimate_domain:
        evidence.append({
            "title": "Configured legitimate registered domain",
            "severity": "info",
            "contribution": 0,
            "detail": (
                f"{registered_domain} matches a configured legitimate brand domain. "
                "This is contextual information only and does not establish that this URL is safe."
            ),
        })

    ml_available = bool(ml_result.get("available"))
    ml_probability = ml_result.get("phishing_probability") if ml_available else None
    model_domain_disagreement = False
    model_heuristic_disagreement = False
    if ml_available and ml_probability is not None:
        if ml_probability >= 0.65:
            add_evidence(
                round(min(20, ml_probability * 20)),
                "Machine-learning phishing probability",
                "high",
                f"Model {ml_result['model_version']} estimated phishing probability of {_probability_text(ml_probability)}; this is not certainty.",
            )
        elif ml_probability >= 0.35:
            add_evidence(
                round(min(10, ml_probability * 10)),
                "Machine-learning uncertainty",
                "medium",
                f"Model {ml_result['model_version']} estimated phishing probability of {_probability_text(ml_probability)}; the probability is not decisive.",
            )
        else:
            add_evidence(
                0,
                "Machine-learning result",
                "info",
                f"Model {ml_result['model_version']} estimated phishing probability of {_probability_text(ml_probability)}; this is not certainty.",
            )

        model_domain_disagreement = known_legitimate_domain and ml_probability >= 0.65
        model_heuristic_disagreement = (
            (ml_probability >= 0.65 and heuristic_score_before_ml < 20)
            or (ml_probability < 0.35 and heuristic_score_before_ml >= 20)
        )
        if model_domain_disagreement:
            add_evidence(
                0,
                "Model/domain disagreement",
                "info",
                "The model predicts phishing for a configured legitimate registered domain. The domain match does not override the prediction.",
            )
        if model_heuristic_disagreement:
            detail = (
                "The model predicts phishing strongly, but supporting heuristic evidence is limited."
                if ml_probability >= 0.65
                else "The model leans legitimate while multiple independent URL indicators or threat evidence are present."
            )
            add_evidence(
                0,
                "Model/heuristic disagreement",
                "info",
                detail,
            )

    score = max(0, min(100, score))

    dns = domain_intel.get("dns", {})
    rdap = domain_intel.get("rdap", {})
    brand_status = brand.get("status", "completed")
    brand_component = _component(
        "completed" if brand_status in {"completed", "no_match"} else brand_status,
        "match" if brand_matches else "no_match",
        brand.get("note", "Local brand impersonation analysis completed."),
    )

    threat_status = threat.get("status", "unavailable")
    threat_result = threat.get("result")
    threat_component = _component(
        threat_status,
        threat_result,
        threat.get("note", "Threat intelligence provider status is reported separately."),
    )
    components = {
        "machine_learning": _component(
            ml_result.get("status", "completed" if ml_available else "unavailable"),
            ml_result.get("prediction"),
            ml_result.get("note", ""),
        ),
        "heuristic_analysis": _component(
            "completed",
            "indicators_found" if heuristic_score_before_ml else "no_indicators",
            "URL structure and lexical heuristic analysis completed.",
        ),
        "brand_impersonation": brand_component,
        "dns_analysis": _component(dns.get("status", "unavailable"), note=dns.get("note", "")),
        "rdap_analysis": _component(rdap.get("status", "unavailable"), note=rdap.get("note", "")),
        "tls_analysis": _component(certificate.get("status", "unavailable"), note=certificate.get("note", "")),
        "threat_intelligence": threat_component,
    }

    component_labels = {
        "machine_learning": "Machine learning",
        "heuristic_analysis": "Heuristic analysis",
        "brand_impersonation": "Brand impersonation analysis",
        "dns_analysis": "DNS analysis",
        "rdap_analysis": "RDAP analysis",
        "tls_analysis": "TLS analysis",
        "threat_intelligence": "Threat intelligence",
    }
    checks_completed = [
        component_labels[name]
        for name, item in components.items()
        if item["status"] == "completed"
    ]
    checks_unavailable = [
        component_labels[name]
        for name, item in components.items()
        if item["status"] != "completed"
    ]
    completed = len(checks_completed)
    total = len(components)
    coverage = round(completed / total * 100)

    external_domain_checks = sum(
        components[name]["status"] == "completed"
        for name in ("dns_analysis", "rdap_analysis", "tls_analysis")
    )
    low_risk_evidence_sufficient = (
        components["machine_learning"]["status"] == "completed"
        and components["heuristic_analysis"]["status"] == "completed"
        and external_domain_checks >= MIN_LOW_RISK_EXTERNAL_CHECKS
        and heuristic_score_before_ml == 0
        and not tls_verification_failed
        and not malicious_providers
        and not suspicious_providers
        and ml_probability is not None
        and ml_probability < 0.35
    )

    score_verdict = verdict_for_score(score)
    if model_domain_disagreement and heuristic_score_before_ml < 20:
        verdict = "inconclusive"
    elif model_heuristic_disagreement:
        verdict = "inconclusive"
    elif score_verdict == "low" and not low_risk_evidence_sufficient:
        verdict = "inconclusive"
        evidence.append({
            "title": "Minimum evidence for low-risk verdict not met",
            "severity": "info",
            "contribution": 0,
            "detail": "A low-risk verdict requires a completed ML prediction, no heuristic risk points, and at least one completed DNS, RDAP, or TLS check.",
        })
    else:
        verdict = score_verdict

    return {
        "risk_score": score,
        "verdict": verdict,
        "evidence": evidence,
        "detection_coverage": {
            "completed": completed,
            "total": total,
            "percentage": coverage,
            "components": components,
            "checks_completed": checks_completed,
            "checks_unavailable": checks_unavailable,
            "minimum_evidence_policy": {
                "low_risk_requires": [
                    "Machine-learning prediction completed",
                    "Heuristic analysis completed",
                    f"At least {MIN_LOW_RISK_EXTERNAL_CHECKS} DNS, RDAP, or TLS check completed",
                    "No confirmed TLS certificate verification failure",
                    "No heuristic risk points",
                    "Estimated phishing probability below 35%",
                ],
                "satisfied": low_risk_evidence_sufficient,
            },
        },
    }
