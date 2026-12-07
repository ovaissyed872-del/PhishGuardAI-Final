import asyncio
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from backend.api.schemas import ScanRequest
from backend.security.url_validator import URLValidationError, validate_url
from backend.services.feature_extractor import extract_features
from backend.services.intelligence import (
    brand_intelligence,
    certificate_intelligence,
    dns_intelligence,
    rdap_intelligence,
    threat_intelligence,
    threat_provider_configuration,
)
from backend.services.risk_engine import calculate_risk


def create_router(get_services):
    router = APIRouter()

    @router.post("/api/scans")
    async def scan_url(payload: ScanRequest, request: Request):
        database, ml_service = get_services()
        try:
            validated = await asyncio.to_thread(validate_url, payload.url)
        except URLValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        features = extract_features(validated)
        if validated["is_ip_literal"]:
            dns_task = asyncio.sleep(0, result={
                "status": "not_applicable",
                "addresses": [validated["hostname"]],
                "note": "DNS hostname lookup is not applicable to a literal IP address.",
            })
            rdap_task = asyncio.sleep(0, result={
                "status": "not_applicable",
                "registration": "Not applicable",
                "note": "RDAP domain registration lookup is not applicable to a literal IP address.",
            })
        else:
            dns_task = dns_intelligence(validated["hostname"])
            rdap_task = rdap_intelligence(validated["registered_domain"])
        certificate_task = certificate_intelligence(
            validated["hostname"],
            validated["scheme"],
            port=validated["port"] or (443 if validated["scheme"] == "https" else 80),
            resolved_addresses=validated["resolved_addresses"],
        )
        dns, rdap, certificate = await asyncio.gather(dns_task, rdap_task, certificate_task)
        brand = brand_intelligence(validated, features)
        threat = await threat_intelligence(validated)
        ml_result = ml_service.predict(features)
        ml_explanation = ml_service.explain(features)
        domain_intel = {"dns": dns, "rdap": rdap, "certificate": certificate}
        risk = calculate_risk(validated, features, domain_intel, ml_result, brand, threat)

        evidence = risk["evidence"]
        findings = [item["detail"] for item in evidence]
        if ml_result["available"]:
            probability = ml_result["phishing_probability"]
            probability_text = "at least 99.99%" if probability >= 0.99995 else f"{probability:.2%}"
            findings.insert(0, f"ML model {ml_result['model_version']} estimated phishing probability {probability_text}; this is not certainty.")
            findings.insert(1, ml_result["calibration"]["note"])
        else:
            findings.insert(0, "Trained machine-learning prediction is unavailable; no ML claim is made.")

        recommendations = [
            "Verify the destination using the organization’s official website or application.",
            "Do not enter passwords, payment details, or personal information until the URL is verified.",
        ]
        if risk["verdict"] in {"high", "critical"}:
            recommendations.insert(0, "Avoid interacting with this URL and treat it as potentially malicious.")
        if risk["verdict"] == "inconclusive":
            recommendations.insert(0, "Assessment is inconclusive; do not interpret this result as a low-risk or safe verdict.")
        if not risk["detection_coverage"]["checks_completed"]:
            recommendations.append("Evidence is insufficient for a definitive assessment.")

        report = {
            "id": str(uuid.uuid4()),
            "url": validated["sanitized"],
            "url_details_redacted": True,
            "privacy_note": "Stored URL omits path, query, and fragment data.",
            "hostname": validated["hostname"],
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "risk_score": risk["risk_score"],
            "verdict": risk["verdict"],
            "evidence": evidence,
            "findings": findings,
            "recommendations": recommendations,
            "features": features,
            "domain_info": {
                "hostname": validated["hostname"],
                "registered_domain": validated["registered_domain"],
                "domain_extension": validated["suffix"],
                "subdomain": validated["subdomain"] or "None detected",
                "protocol": validated["scheme"].upper(),
                "rdap": rdap,
                "dns": dns,
            },
            "certificate": certificate,
            "threat_intelligence": threat,
            "brand_impersonation": brand,
            "model": ml_result,
            "ml_explanation": ml_explanation,
            "detection_coverage": risk["detection_coverage"],
            "assessment_note": (
                "Low-risk verdicts require a completed ML prediction, heuristic analysis, and at least one completed DNS, RDAP, or TLS check."
                if risk["verdict"] == "low"
                else "An inconclusive verdict indicates insufficient or conflicting evidence; it does not imply safety."
                if risk["verdict"] == "inconclusive"
                else None
            ),
            "simulated": False,
        }
        database.save_scan(report)
        return report

    @router.get("/api/scans")
    async def scan_history(
        search: str = Query(default="", max_length=253),
        verdict: str = Query(default="", max_length=16),
        limit: int = Query(default=100, ge=1, le=500),
    ):
        if verdict and verdict not in {"low", "moderate", "suspicious", "high", "critical", "inconclusive"}:
            raise HTTPException(status_code=422, detail="Unsupported verdict filter.")
        database, _ml_service = get_services()
        return {"items": database.list_scans(search=search, verdict=verdict, limit=limit)}

    @router.get("/api/scans/{scan_id}")
    async def scan_result(scan_id: uuid.UUID):
        database, _ml_service = get_services()
        report = database.get_scan(str(scan_id))
        if report is None:
            raise HTTPException(status_code=404, detail="Scan report was not found.")
        return report

    @router.delete("/api/scans/{scan_id}")
    async def delete_scan(scan_id: uuid.UUID):
        database, _ml_service = get_services()
        scan_id = str(scan_id)
        if not database.delete_scan(scan_id):
            raise HTTPException(status_code=404, detail="Scan report was not found.")
        return {"deleted": True, "id": scan_id}

    @router.delete("/api/scans")
    async def clear_history():
        database, _ml_service = get_services()
        database.clear()
        return {"cleared": True}

    @router.get("/api/dashboard")
    async def dashboard():
        database, _ml_service = get_services()
        statistics = database.statistics()
        recent = database.list_scans(limit=5)
        return {**statistics, "recent": recent}

    @router.get("/api/threat-intelligence/status")
    async def threat_provider_status():
        return threat_provider_configuration()

    @router.get("/api/health")
    async def health():
        return {
            "status": "healthy",
            "database": "not_checked",
            "machine_learning": "not_checked",
        }

    @router.get("/api/ready")
    async def readiness():
        _database, ml_service = get_services()
        return {
            "status": "ready",
            "database": "ready",
            "machine_learning": "available" if ml_service.model is not None else "unavailable",
        }

    @router.get("/api/scans/{scan_id}/report.json")
    async def json_report(scan_id: uuid.UUID):
        database, _ml_service = get_services()
        report = database.get_scan(str(scan_id))
        if report is None:
            raise HTTPException(status_code=404, detail="Scan report was not found.")
        return JSONResponse(report)

    @router.get("/api/scans/{scan_id}/report.pdf")
    async def pdf_report(scan_id: uuid.UUID):
        database, _ml_service = get_services()
        scan_id = str(scan_id)
        report = database.get_scan(scan_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Scan report was not found.")
        from io import BytesIO
        buffer = BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=letter)
        pdf.setTitle(f"PhishGuard AI Report {scan_id}")
        pdf.drawString(72, 750, "PhishGuard AI - Security Scan Report")
        pdf.drawString(72, 730, f"URL: {report['url']}")
        pdf.drawString(72, 710, f"Scanned: {report['scanned_at']}")
        pdf.drawString(72, 690, f"Risk: {report['risk_score']}/100 - {report['verdict']}")
        pdf.drawString(72, 670, f"ML model: {report['model']['model_version']}")
        probability = report["model"].get("phishing_probability")
        probability_text = "Unavailable" if probability is None else "at least 99.99%" if probability >= 0.99995 else f"{probability:.2%}"
        coverage = report["detection_coverage"]
        pdf.drawString(72, 650, f"Estimated phishing probability: {probability_text}")
        pdf.drawString(72, 630, f"Calibration: {report['model'].get('calibration', {}).get('note', 'Unavailable')}"[:105])
        pdf.drawString(72, 610, f"Detection coverage: {coverage['completed']}/{coverage['total']} components ({coverage['percentage']}%)")
        y = 580
        pdf.drawString(72, y, "Evidence:")
        y -= 20
        for item in report["evidence"]:
            line = f"- [{item['severity']}] {item['title']}: {item['detail']}"
            pdf.drawString(72, y, line[:100])
            y -= 18
            if y < 72:
                pdf.showPage()
                y = 750
        pdf.drawString(72, max(y - 10, 72), "Recommendation: Never rely on a low-risk result as a guarantee of safety.")
        pdf.save()
        buffer.seek(0)
        return Response(content=buffer.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="phishguard-{scan_id}.pdf"'})

    return router
