export type RiskLevel = 'low' | 'moderate' | 'suspicious' | 'high' | 'critical' | 'inconclusive'

export interface ScanResult {
  id: string
  url: string
  hostname: string
  scannedAt: string
  riskScore: number
  verdict: RiskLevel
  evidence: Array<{ title: string; severity: string; contribution: number; detail: string }>
  indicators: string[]
  domainInfo: {
    hostname: string
    protocol: string
    subdomain: string
    note?: string
    registered_domain?: string
    domain_extension?: string
  }
  certificate: {
    status?: string
    valid?: boolean | null
    hostname_match?: boolean | null
    expires_at?: string | null
    note: string
  }
  threatIntel: {
    status: string
    note: string
    result?: string | null
    confirmed_matches?: Array<{ provider: string; match: string }>
    providers?: Array<{
      provider: string
      lookup_status?: string
      status?: string
      verdict?: string
      evidence_details?: Array<Record<string, string | number | string[]>>
      lookup_timestamp?: string | null
      response_latency_ms?: number | null
      cache_status?: string
      error_information?: { code: string; message: string } | null
      note?: string
    }>
    evidence_coverage?: { configured: number; successful: number; total: number }
    provider_disagreement?: boolean
    disagreement_details?: { malicious_or_suspicious: string[]; no_match: string[] } | null
    last_checked_at?: string | null
  }
  findings: string[]
  recommendations: string[]
  features?: Record<string, unknown>
  brand_impersonation?: { status: string; impersonation_candidates: unknown[] }
  model?: {
    available: boolean
    status?: string
    prediction: string | null
    phishing_probability: number | null
    raw_phishing_probability?: number | null
    model_version: string
    calibration?: { available: boolean; independently_validated: boolean; note: string }
    note: string
  }
  ml_explanation?: { available: boolean; contributions: Array<{ feature: string; contribution: number }>; note: string }
  detection_coverage?: {
    completed: number
    total: number
    percentage: number
    components?: Record<string, { status: string; result: string | null; note: string }>
    checks_completed: string[]
    checks_unavailable: string[]
    minimum_evidence_policy?: { low_risk_requires: string[]; satisfied: boolean }
  }
  assessmentNote?: string | null
  simulated: boolean
}

export interface ScanHistoryItem extends ScanResult {}
