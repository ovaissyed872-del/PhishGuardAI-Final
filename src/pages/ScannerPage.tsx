import { useCallback, useRef, useState, type FormEvent } from 'react'
import { motion } from 'framer-motion'
import {
  AlertTriangle, ArrowDownToLine, ArrowRight, Check, CircleHelp, Clock3,
  FileSearch2, Globe2, Info, LockKeyhole, Search, ShieldAlert, ShieldCheck,
  Sparkles, X, Zap,
} from 'lucide-react'
import { useAppContext } from '../context/AppContext'
import { isValidHttpUrl } from '../services/scanService'
import { getReportUrl, scanUrl } from '../services/api'
import { scanStages } from '../data/mockData'
import type { RiskLevel, ScanResult } from '../types'

function riskLabel(risk: RiskLevel) {
  return {
    low: 'Low risk',
    moderate: 'Moderate risk',
    suspicious: 'Suspicious',
    high: 'High risk',
    critical: 'Critical risk',
    inconclusive: 'Inconclusive',
  }[risk]
}

function verdictMessage(risk: RiskLevel) {
  return {
    low: { heading: 'No strong risk indicators detected', detail: 'This limited assessment is not a guarantee of safety.' },
    moderate: { heading: 'Some risk indicators detected', detail: 'Review the evidence and verify the destination before proceeding.' },
    suspicious: { heading: 'This URL needs a closer look', detail: 'Treat this URL cautiously and verify it through a trusted source.' },
    high: { heading: 'High-risk indicators detected', detail: 'Avoid interacting with this URL until it has been independently verified.' },
    critical: { heading: 'Critical risk indicators detected', detail: 'Do not interact with this URL; verify through an independent trusted channel.' },
    inconclusive: { heading: 'Assessment is inconclusive', detail: 'Evidence is insufficient or conflicting; do not interpret this as a low-risk result.' },
  }[risk]
}

function probabilityLabel(value: number | null | undefined) {
  if (value == null) return 'Unavailable'
  const percentage = value * 100
  return percentage >= 99.995 ? '≥99.99%' : `${percentage.toFixed(2)}%`
}

function threatProviderStatusLabel(status: string, errorCode?: string | null) {
  if (errorCode?.endsWith('_blocked') || errorCode === 'privacy_policy') return 'Blocked for privacy'
  if (errorCode === 'missing_credential') return 'API key missing'
  if (errorCode === 'terms_review_required') return 'Terms approval required'
  if (errorCode === 'lookups_disabled') return 'Provider lookup disabled'
  if (status === 'MALICIOUS') return 'Threat detected'
  if (status === 'SUSPICIOUS') return 'Suspicious threat indicator'
  if (status === 'NO_MATCH') return 'No known threat found'
  if (status === 'RATE_LIMITED') return 'Rate limit exceeded'
  if (status === 'NOT_CONFIGURED') return 'API key missing'
  if (['TIMEOUT', 'UNAVAILABLE', 'ERROR'].includes(status)) return 'Provider unavailable'
  return status.replaceAll('_', ' ').toLowerCase()
}

function downloadReport(result: ScanResult, type: 'json' | 'pdf') {
  window.open(getReportUrl(result.id, type), '_blank', 'noopener,noreferrer')
}

export default function ScannerPage() {
  const {
    addScan, currentReport, setCurrentReport, draftUrl, setDraftUrl,
  } = useAppContext()
  const [input, setInput] = useState(draftUrl)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState('')
  const runningRef = useRef(false)

  const runScan = useCallback(async (value: string) => {
    if (runningRef.current) return
    const trimmed = value.trim()
    const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`
    if (!trimmed || !isValidHttpUrl(normalized)) {
      setError('Enter a valid URL, including a domain such as example.com.')
      return
    }
    runningRef.current = true
    setError('')
    setInput(normalized)
    setDraftUrl(normalized)
    setCurrentReport(null)
    setScanning(true)
    try {
      const result = await scanUrl(normalized)
      addScan(result)
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : 'The backend could not complete the scan.')
    } finally {
      setScanning(false)
      runningRef.current = false
    }
  }, [addScan, setCurrentReport, setDraftUrl])

  function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void runScan(input)
  }

  const result = currentReport
  const meterStyle = result ? { '--score-angle': `${result.riskScore * 3.6}deg` } as React.CSSProperties : undefined
  const stageComponents = [
    ['heuristic_analysis'],
    ['dns_analysis', 'rdap_analysis'],
    ['tls_analysis'],
    ['machine_learning'],
    ['brand_impersonation'],
    ['threat_intelligence'],
  ]
  const coverageComponents = result?.detection_coverage?.components

  return (
    <motion.div className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" /> URL ANALYSIS</div><h1>Website scanner</h1><p>Review URL structure and the backend evidence available for each assessment.</p></div>
        <div className="mock-status"><span className="demo-tag">URL SAFEGUARDS</span><span><Info size={13} /> Private IP targets are blocked</span></div>
      </div>

      <section className="scanner-entry surface">
        <div className="scanner-entry-head"><div className="scan-icon-large"><Search size={20} /></div><div><h2>Analyze a website URL</h2><p>The backend runs URL security checks without loading or executing the destination.</p></div></div>
        <form className="scanner-form" onSubmit={submitScan}>
          <div className={`scanner-input-box ${error ? 'has-error' : ''}`}>
            <Globe2 size={18} />
            <input value={input} maxLength={2048} onChange={(event) => { setInput(event.target.value); setError('') }} placeholder="https://example.com" aria-label="Website URL" aria-invalid={Boolean(error)} aria-describedby={error ? 'scanner-error' : undefined} disabled={scanning} />
            {input && !scanning && <button className="clear-input" type="button" onClick={() => setInput('')} aria-label="Clear URL"><X size={15} /></button>}
          </div>
          <button className="button button-primary scan-submit" type="submit" disabled={scanning}><>{scanning ? <span className="spinner" /> : <Zap size={16} />}{scanning ? 'Analyzing...' : 'Scan website'}</></button>
        </form>
        {error && <div id="scanner-error" className="form-error scanner-error" role="alert"><AlertTriangle size={14} />{error}</div>}
        <div className="scanner-note"><LockKeyhole size={13} /> Private by design <span>·</span> This frontend performs no network requests to the submitted URL</div>
      </section>

      <section className="stages-section">
        <div className="section-heading stages-heading"><div><h2>Detection stages</h2><p>Stage status is reported by the backend response; no progress is simulated.</p></div><span className={`stage-progress ${scanning ? 'processing' : ''}`} role={scanning ? 'status' : undefined} aria-live={scanning ? 'polite' : undefined}>{scanning ? 'WAITING FOR BACKEND ANALYSIS' : result ? 'ANALYSIS COMPLETE' : 'READY TO ANALYZE'}</span></div>
        <div className="stage-grid">
          {scanStages.map((stage, index) => {
            const componentStatuses = stageComponents[index]
              .map((name) => coverageComponents?.[name]?.status)
              .filter((status): status is string => Boolean(status))
            const stageStatus = componentStatuses.includes('completed')
              ? 'completed'
              : componentStatuses.includes('not_applicable')
                ? 'not_applicable'
                  : componentStatuses.find((status) => ['failed', 'unavailable', 'skipped', 'rate_limited', 'timeout'].includes(status))
            const completed = Boolean(result && stageStatus === 'completed')
            return (
              <div className={`stage-item ${completed ? 'complete' : ''}`} key={stage}>
                <div className="stage-state">{completed ? <Check size={14} /> : <span>{String(index + 1).padStart(2, '0')}</span>}</div>
                <span>{stage}</span>
                {result && <span className={completed ? 'stage-done' : 'stage-status-unavailable'}>{stageStatus?.replaceAll('_', ' ') ?? 'not reported'}</span>}
              </div>
            )
          })}
        </div>
      </section>

      {result ? (
        <motion.section className="results-section" key={result.id} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
          <div className="results-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> ANALYSIS REPORT</div><h2>Scan results</h2><p>Generated {new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(result.scannedAt))} <span>·</span> <strong>Backend assessment</strong></p></div><div style={{ display: 'flex', gap: 8 }}><button className="button button-secondary" onClick={() => downloadReport(result, 'json')}><ArrowDownToLine size={15} /> JSON</button><button className="button button-secondary" onClick={() => downloadReport(result, 'pdf')}><ArrowDownToLine size={15} /> PDF</button></div></div>
          <div className={`result-banner ${result.verdict}`}>
            <div className="result-score-wrap"><div className={`score-gauge ${result.verdict}`} style={meterStyle} role="img" aria-label={`Hybrid risk score ${result.riskScore} out of 100, verdict ${riskLabel(result.verdict)}`}><div><strong>{result.riskScore}</strong><span>RISK SCORE</span></div></div><small>Evidence score, not probability</small></div>
            <div className="result-verdict-copy"><span className={`risk-pill large ${result.verdict}`}>{result.verdict === 'high' || result.verdict === 'critical' ? <ShieldAlert size={14} /> : result.verdict === 'low' ? <ShieldCheck size={14} /> : <AlertTriangle size={14} />}{riskLabel(result.verdict)}</span><h3>{verdictMessage(result.verdict).heading}</h3><p>{verdictMessage(result.verdict).detail}</p></div>
            <div className="probability-box"><span>Estimated phishing probability</span><strong>{probabilityLabel(result.model?.phishing_probability)}</strong><small>{result.model?.calibration?.available ? result.model.calibration.independently_validated ? 'Calibrated; independently validated' : 'Calibrated; not independently validated' : result.model?.available ? 'Uncalibrated estimate' : 'Model unavailable'}</small></div>
          </div>
          <div className="result-domain-strip"><Globe2 size={15} /><span>{result.url}</span><span className="domain-strip-meta"><Clock3 size={13} /> Just now</span></div>

          <div className="result-details-grid">
            <ResultPanel title="Evidence & indicators" icon={<FileSearch2 size={16} />} className="evidence-panel">
              <div className="evidence-list">{result.evidence.map((entry) => <div className="evidence-row" key={entry.title}><span className={`evidence-check ${entry.severity}`}><Info size={12} /></span><span><strong>{entry.title}: </strong>{entry.detail} <small>+{entry.contribution}</small></span></div>)}</div>
              <div className="indicator-tags">{result.indicators.map((item) => <span className="indicator-tag" key={item}>{item}</span>)}</div>
            </ResultPanel>
            <ResultPanel title="Domain information" icon={<Globe2 size={16} />}>
              <InfoRow label="Hostname" value={result.domainInfo.hostname} />
              <InfoRow label="Protocol" value={result.domainInfo.protocol} />
              <InfoRow label="Subdomain" value={result.domainInfo.subdomain} />
              <div className="inconclusive-note"><CircleHelp size={13} />{result.domainInfo.note || 'RDAP, DNS, and ownership details reflect only checks that completed successfully.'}</div>
            </ResultPanel>
            <ResultPanel title="Certificate & connection" icon={<LockKeyhole size={16} />}>
              <div className="status-result"><span className="status-unavailable"><Info size={13} />{result.certificate.valid === null || result.certificate.valid === undefined ? 'Unavailable' : result.certificate.valid ? 'Certificate inspected' : 'HTTP / unavailable'}</span></div>
              <p className="result-muted-copy">{result.certificate.note || 'Certificate details could not be verified.'}</p>
            </ResultPanel>
            <ResultPanel title="Threat intelligence" icon={<ShieldAlert size={16} />}>
              <div className="status-result"><span className="status-unavailable"><Info size={13} />{result.threatIntel.result ?? result.threatIntel.status.replaceAll('_', ' ')}</span></div>
              <p className="result-muted-copy">{result.threatIntel.note}</p>
              {result.threatIntel.evidence_coverage && <p className="result-muted-copy">Provider evidence: {result.threatIntel.evidence_coverage.successful}/{result.threatIntel.evidence_coverage.total} lookups succeeded.</p>}
              {result.threatIntel.provider_disagreement && <p className="intel-provider-error">Provider disagreement: positive and no-match responses differ. No-match does not establish legitimacy.</p>}
              {result.threatIntel.providers?.map((provider) => {
                const status = provider.lookup_status ?? provider.status ?? 'UNKNOWN'
                return (
                  <div className="scan-provider-result" key={provider.provider}>
                    <strong>{provider.provider}</strong>
                    <span>{threatProviderStatusLabel(status, provider.error_information?.code)}</span>
                    <small>{provider.cache_status === 'CACHED' ? 'Cached result' : ['MALICIOUS', 'SUSPICIOUS', 'NO_MATCH'].includes(status) ? 'Fresh result' : provider.lookup_timestamp ? 'Live check attempt' : 'Not checked'} · {provider.lookup_timestamp ? new Intl.DateTimeFormat('en', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(provider.lookup_timestamp)) : 'No timestamp'}</small>
                    {provider.error_information && <small>{provider.error_information.message}</small>}
                  </div>
                )
              })}
            </ResultPanel>
            <ResultPanel title="Detection coverage" icon={<CircleHelp size={16} />}>
              <p className="result-muted-copy">{result.detection_coverage ? `${result.detection_coverage.completed}/${result.detection_coverage.total} components completed (${result.detection_coverage.percentage}%).` : 'Coverage details are unavailable.'}</p>
              {coverageComponents && <ul className="plain-list">{Object.entries(coverageComponents).map(([name, component]) => (
                <li key={name}>{name.replaceAll('_', ' ')}: {component.status.replaceAll('_', ' ')}{component.result ? ` (${component.result.replaceAll('_', ' ')})` : ''}</li>
              ))}</ul>}
              {result.model?.calibration && <p className="result-muted-copy">{result.model.calibration.note}</p>}
            </ResultPanel>
            <ResultPanel title="Explainable AI findings" icon={<Sparkles size={16} />}>
              <ul className="plain-list">{result.findings.map((finding) => <li key={finding}>{finding}</li>)}</ul>
              <span className="explainability-note">{result.model?.available ? `Generated with ${result.model.model_version}.` : 'Generated from explainable heuristic evidence; no trained model is installed.'}</span>
              {result.ml_explanation?.available && result.ml_explanation.contributions.length > 0 && (
                <div className="indicator-tags" style={{ marginTop: 9 }}>
                  {result.ml_explanation.contributions.slice(0, 5).map((item) => (
                    <span className="indicator-tag" key={item.feature}>
                      {item.feature}: {item.contribution > 0 ? '+' : ''}{item.contribution.toFixed(4)}
                    </span>
                  ))}
                </div>
              )}
            </ResultPanel>
            <ResultPanel title="Recommended actions" icon={<ArrowRight size={16} />}>
              <ul className="recommendation-list">{result.recommendations.map((recommendation, index) => <li key={recommendation}><span>{index + 1}</span>{recommendation}</li>)}</ul>
            </ResultPanel>
          </div>
          <div className="result-safety-note"><Info size={15} /><span><strong>Important:</strong> This backend assessment combines available evidence only. Unknown or unavailable checks are disclosed and are not treated as malicious. No low-risk verdict guarantees website safety.{result.assessmentNote ? ` ${result.assessmentNote}` : ''}</span></div>
        </motion.section>
      ) : (
        !scanning && <div className="scanner-empty"><div className="empty-shield"><ShieldCheck size={24} /></div><div><strong>{currentReport ? 'Report cleared for a new scan' : 'Ready when you are'}</strong><span>Enter a URL to request a backend assessment with available evidence.</span></div></div>
      )}
    </motion.div>
  )
}

function ResultPanel({ title, icon, className = '', children }: { title: string; icon: React.ReactNode; className?: string; children: React.ReactNode }) {
  return <section className={`surface result-panel ${className}`}><div className="result-panel-title"><span>{icon}</span><h3>{title}</h3></div>{children}</section>
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return <div className="info-row"><span>{label}</span><strong>{value}</strong></div>
}
