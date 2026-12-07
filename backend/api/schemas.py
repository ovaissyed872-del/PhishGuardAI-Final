from pydantic import BaseModel, ConfigDict, Field


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    url: str = Field(min_length=1, max_length=2048, strict=True)


class ScanResponse(BaseModel):
    id: str
    url: str
    hostname: str
    scanned_at: str
    risk_score: int
    verdict: str
    evidence: list[dict]
    findings: list[str]
    recommendations: list[str]
    features: dict
    domain_info: dict
    certificate: dict
    threat_intelligence: dict
    brand_impersonation: dict
    model: dict
    ml_explanation: dict
    detection_coverage: dict
    simulated: bool = False
