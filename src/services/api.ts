import type { ScanResult } from '../types'

const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

interface BackendScan {
  id: string
  url: string
  hostname: string
  scanned_at: string
  risk_score: number
  verdict: ScanResult['verdict']
  evidence: Array<{ title: string; severity: string; contribution: number; detail: string }>
  findings: string[]
  recommendations: string[]
  features?: Record<string, unknown>
  domain_info: ScanResult['domainInfo']
  certificate: ScanResult['certificate']
  threat_intelligence: ScanResult['threatIntel']
  brand_impersonation?: ScanResult['brand_impersonation']
  model?: ScanResult['model']
  ml_explanation?: ScanResult['ml_explanation']
  detection_coverage?: ScanResult['detection_coverage']
  assessment_note?: string | null
  simulated: boolean
}

function normalizeScan(scan: BackendScan): ScanResult {
  return {
    id: scan.id,
    url: scan.url,
    hostname: scan.hostname,
    scannedAt: scan.scanned_at,
    riskScore: scan.risk_score,
    verdict: scan.verdict,
    evidence: scan.evidence,
    indicators: scan.evidence.map((item) => item.title),
    domainInfo: scan.domain_info,
    certificate: scan.certificate,
    threatIntel: scan.threat_intelligence,
    findings: scan.findings,
    recommendations: scan.recommendations,
    features: scan.features,
    brand_impersonation: scan.brand_impersonation,
    model: scan.model,
    ml_explanation: scan.ml_explanation,
    detection_coverage: scan.detection_coverage,
    assessmentNote: scan.assessment_note,
    simulated: scan.simulated,
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...init?.headers,
    },
  })
  if (!response.ok) {
    let detail = `Request failed with status ${response.status}.`
    try {
      const body = await response.json() as { detail?: string }
      if (body.detail) detail = body.detail
    } catch {
      // Preserve the status-based fallback when an error response is not JSON.
    }
    throw new Error(detail)
  }
  return response.json() as Promise<T>
}

export async function scanUrl(url: string): Promise<ScanResult> {
  const scan = await request<BackendScan>('/api/scans', {
    method: 'POST',
    body: JSON.stringify({ url }),
  })
  return normalizeScan(scan)
}

export async function getScanHistory(search = '', verdict = ''): Promise<{ items: ScanResult[] }> {
  const params = new URLSearchParams()
  if (search) params.set('search', search)
  if (verdict) params.set('verdict', verdict)
  const suffix = params.size ? `?${params}` : ''
  const response = await request<{ items: BackendScan[] }>(`/api/scans${suffix}`)
  return { items: response.items.map(normalizeScan) }
}

export async function getScan(scanId: string): Promise<ScanResult> {
  return normalizeScan(await request<BackendScan>(`/api/scans/${encodeURIComponent(scanId)}`))
}

export function deleteScan(scanId: string): Promise<{ deleted: boolean }> {
  return request<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, { method: 'DELETE' })
}

export function clearScanHistory(): Promise<{ cleared: boolean }> {
  return request<{ cleared: boolean }>('/api/scans', { method: 'DELETE' })
}

export interface DashboardData {
  total_scans: number
  low_risk: number
  moderate_risk: number
  suspicious: number
  high_risk: number
  critical_risk: number
  trend: Array<{ day: string; low: number; moderate: number; suspicious: number; high: number; critical: number }>
  recent: ScanResult[]
}

export async function getDashboard(): Promise<DashboardData> {
  const dashboard = await request<Omit<DashboardData, 'recent'> & { recent: BackendScan[] }>('/api/dashboard')
  return { ...dashboard, recent: dashboard.recent.map(normalizeScan) }
}

export interface ThreatProviderConfiguration {
  enabled: boolean
  domain_allowlist_configured: boolean
  allowlisted_domain_count: number
  providers: Array<{
    provider: string
    status: 'CONFIGURED' | 'NOT_CONFIGURED' | 'DISABLED'
    enabled: boolean
    terms_approved: boolean
    credential_configured: boolean
    note: string
  }>
  note: string
}

export function getThreatProviderConfiguration(): Promise<ThreatProviderConfiguration> {
  return request<ThreatProviderConfiguration>('/api/threat-intelligence/status')
}

export function getHealth(): Promise<{ status: string }> {
  return request<{ status: string }>('/api/health')
}

export function getReportUrl(scanId: string, type: 'json' | 'pdf') {
  return `${API_BASE}/api/scans/${encodeURIComponent(scanId)}/report.${type}`
}
