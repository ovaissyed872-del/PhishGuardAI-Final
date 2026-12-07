import { useEffect, useState } from 'react'
import { motion } from 'framer-motion'
import { AlertTriangle, CheckCircle2, Clock3, Info, ShieldAlert } from 'lucide-react'
import { getDashboard, getThreatProviderConfiguration } from '../services/api'
import type { ScanResult } from '../types'

const providerNames = ['VirusTotal', 'Google Web Risk', 'PhishTank', 'URLhaus']

function formatTime(value?: string | null) {
  if (!value) return 'Not checked'
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? 'Timestamp unavailable'
    : new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' }).format(date)
}

function displayStatus(status: string) {
  return status.replaceAll('_', ' ').toLowerCase()
}

function providerStatusLabel(status?: string, errorCode?: string | null) {
  if (errorCode?.endsWith('_blocked') || errorCode === 'privacy_policy') return 'Blocked for privacy'
  if (errorCode === 'missing_credential') return 'API key missing'
  if (errorCode === 'terms_review_required') return 'Disabled · terms approval required'
  if (errorCode === 'lookups_disabled') return 'Provider lookup disabled'
  switch (status) {
    case 'MALICIOUS':
      return 'Threat detected'
    case 'SUSPICIOUS':
      return 'Suspicious threat indicator'
    case 'NO_MATCH':
      return 'No known threat found'
    case 'NOT_CONFIGURED':
      return 'API key missing'
    case 'RATE_LIMITED':
      return 'Rate limit exceeded'
    case 'TIMEOUT':
    case 'UNAVAILABLE':
    case 'ERROR':
      return 'Provider unavailable'
    case 'DISABLED':
      return 'Provider lookup disabled'
    default:
      return status ? displayStatus(status) : 'Not checked'
  }
}

export default function IntelligencePage() {
  const [configuration, setConfiguration] = useState<Awaited<ReturnType<typeof getThreatProviderConfiguration>> | null>(null)
  const [latestScan, setLatestScan] = useState<ScanResult | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    async function load() {
      const [configResult, dashboardResult] = await Promise.allSettled([
        getThreatProviderConfiguration(),
        getDashboard(),
      ])
      if (!active) return
      if (configResult.status === 'fulfilled') {
        setConfiguration(configResult.value)
      } else {
        setError('Provider configuration is unavailable. Check the backend connection.')
      }
      if (dashboardResult.status === 'fulfilled') {
        setLatestScan(dashboardResult.value.recent[0] ?? null)
      } else if (configResult.status === 'fulfilled') {
        setError('Provider configuration loaded, but recent scan results are unavailable.')
      }
    }
    void load()
    return () => { active = false }
  }, [])

  const providerResults = latestScan?.threatIntel.providers ?? []
  const successfulCount = latestScan?.threatIntel.evidence_coverage?.successful ?? 0
  const configuredCount = configuration?.providers.filter((provider) => provider.enabled).length ?? 0

  return (
    <motion.div className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <div className="page-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> PROVIDER STATUS</div>
          <h1>Threat intelligence</h1>
          <p>Backend provider configuration and results from the most recent scan.</p>
        </div>
        <span className="data-source-chip">
          <span className={configuredCount ? 'live-dot' : ''} />
          {configuredCount} OF {providerNames.length} ACTIVE
        </span>
      </div>

      {error && <div className="intel-live-notice warning"><AlertTriangle size={16} /><span>{error}</span></div>}

      {configuration && !configuration.enabled && (
        <div className="intel-live-notice warning">
          <Info size={16} />
          <span><strong>External lookups are disabled.</strong> Enable them only after reviewing provider terms, privacy controls, and account entitlements.</span>
        </div>
      )}
      {configuration?.enabled && !configuration.domain_allowlist_configured && (
        <div className="intel-live-notice warning">
          <Info size={16} />
          <span><strong>No domains are approved for external lookup.</strong> Add reviewed registered domains to the backend allowlist; all scan-time lookups remain blocked until then.</span>
        </div>
      )}

      {latestScan?.threatIntel.provider_disagreement && (
        <div className="intel-live-notice warning">
          <AlertTriangle size={16} />
          <span><strong>Provider disagreement.</strong> Positive and no-match responses differ. No-match is not evidence that the URL is legitimate.</span>
        </div>
      )}

      <div className="intel-summary-grid">
        <section className="surface intel-summary-card">
          <div className="intel-summary-icon"><ShieldAlert size={18} /></div>
          <div><span>Active providers</span><strong>{configuration ? `${configuredCount}/${providerNames.length}` : '—'}</strong><small>Credentials remain backend-only</small></div>
        </section>
        <section className="surface intel-summary-card">
          <div className="intel-summary-icon"><CheckCircle2 size={18} /></div>
          <div><span>Successful latest lookups</span><strong>{latestScan ? `${successfulCount}/${providerResults.length}` : '—'}</strong><small>{latestScan ? `Scan ${latestScan.id.slice(0, 8)}` : 'No scan result available'}</small></div>
        </section>
        <section className="surface intel-summary-card">
          <div className="intel-summary-icon"><Clock3 size={18} /></div>
          <div><span>Latest provider check</span><strong className="intel-time">{formatTime(latestScan?.threatIntel.last_checked_at)}</strong><small>{latestScan ? 'Most recent scan only' : 'No provider check recorded'}</small></div>
        </section>
      </div>

      <section className="surface intel-provider-panel">
        <div className="section-heading">
          <div><h2>Provider availability and findings</h2><p>Connectivity is only established when a scan returns a provider result.</p></div>
        </div>
        <div className="intel-provider-list">
          {providerNames.map((name) => {
            const config = configuration?.providers.find((provider) => provider.provider === name)
            const result = providerResults.find((provider) => provider.provider === name)
            const status = result?.lookup_status ?? result?.status
            const configured = config?.status === 'CONFIGURED'
            const completedLookup = ['MALICIOUS', 'SUSPICIOUS', 'NO_MATCH'].includes(status ?? '')
            const label = status
              ? providerStatusLabel(status, result?.error_information?.code)
              : configured
                ? 'configured · not checked'
                : config?.status === 'NOT_CONFIGURED'
                  ? 'API key missing'
                  : config?.status === 'DISABLED'
                    ? 'Provider lookup disabled'
                  : 'status unavailable'
            const verdict = result?.verdict
            const evidence = result?.evidence_details ?? []
            const statusClass = status?.toLowerCase() ?? (configured ? 'configured' : 'unknown')
            return (
              <article className="intel-provider-row" key={name}>
                <div className="intel-provider-main">
                  <div className="intel-provider-title">
                    <span className={`intel-provider-icon ${verdict === 'MALICIOUS' ? 'danger' : verdict === 'SUSPICIOUS' ? 'warning' : ''}`}>
                      {verdict === 'MALICIOUS' ? <ShieldAlert size={16} /> : <Info size={16} />}
                    </span>
                    <div><strong>{name}</strong><span>{config?.note ?? 'Provider configuration unavailable.'}</span></div>
                  </div>
                  <div className="intel-provider-meta">
                    <span className={`intel-status ${statusClass}`}>{label}</span>
                    {verdict && <span>Verdict: {displayStatus(verdict)}</span>}
                    <span>{result?.cache_status === 'CACHED' ? 'Cached result' : completedLookup ? 'Fresh result' : result?.lookup_timestamp ? 'Live check attempt' : 'Not checked'}</span>
                    <span>{formatTime(result?.lookup_timestamp)}</span>
                    {result?.response_latency_ms != null && <span>{result.response_latency_ms.toFixed(0)} ms</span>}
                  </div>
                  {evidence.length > 0 && (
                    <ul className="intel-evidence-list">
                      {evidence.map((item, index) => (
                        <li key={`${name}-${index}`}>
                          {[item.category, item.type, item.activity, item.count == null ? null : `${item.count} report(s)`]
                            .filter(Boolean).join(' · ')}
                        </li>
                      ))}
                    </ul>
                  )}
                  {result?.error_information && <p className="intel-provider-error">{result.error_information.message}</p>}
                </div>
              </article>
            )
          })}
        </div>
      </section>

      <div className="intel-live-notice">
        <Info size={16} />
        <span>
          <strong>Privacy and interpretation.</strong> Eligible lookups transmit only the scheme and registered domain, and only for exact domains in the operator allowlist. URLs with paths, query parameters, IP literals, identifying subdomains, credentials, or token-like values are blocked. A no-match result does not prove safety; URLhaus malware-distribution listings are not, by themselves, phishing labels. Provider coverage, freshness, and accuracy vary.
        </span>
      </div>
    </motion.div>
  )
}
