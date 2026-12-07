import { useEffect, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { motion } from 'framer-motion'
import {
  ArrowRight, Globe2, Search, ShieldAlert,
  ShieldCheck, Sparkles, ScanLine, TriangleAlert,
} from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis,
} from 'recharts'
import { useAppContext } from '../context/AppContext'
import { isValidHttpUrl } from '../services/scanService'
import { getDashboard, type DashboardData } from '../services/api'
import type { ScanResult } from '../types'

function formatMetric(value: number | undefined, loading: boolean, error: string) {
  if (loading) return '—'
  if (error) return 'Unavailable'
  return String(value ?? 0)
}

function displayTime(value: string) {
  return new Intl.DateTimeFormat('en', { hour: 'numeric', minute: '2-digit' }).format(new Date(value))
}

function verdictLabel(verdict: ScanResult['verdict']) {
  return {
    low: 'Low risk',
    moderate: 'Moderate risk',
    suspicious: 'Suspicious',
    high: 'High risk',
    critical: 'Critical risk',
    inconclusive: 'Inconclusive',
  }[verdict]
}

function RecentActivity({ items }: { items: ScanResult[] }) {
  return (
    <div className="activity-list">
      {items.slice(0, 4).map((item) => (
        <div className="activity-row" key={item.id}>
          <div className={`activity-icon ${item.verdict}`}><Globe2 size={15} /></div>
          <div className="activity-domain"><strong>{item.hostname}</strong><span>{displayTime(item.scannedAt)} <i>·</i> Backend scan</span></div>
          <span className={`risk-pill ${item.verdict}`}>{verdictLabel(item.verdict)}</span>
          <span className="activity-score">{item.riskScore}<small>/100</small></span>
        </div>
      ))}
      {!items.length && <div className="empty-inline">No scan activity yet. Start with a URL scan.</div>}
    </div>
  )
}

export default function OverviewPage() {
  const navigate = useNavigate()
  const { history, historyError, historyLoading, setDraftUrl } = useAppContext()
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const [today] = useState(() => new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric' }).format(new Date()))
  const [dashboard, setDashboard] = useState<DashboardData | null>(null)
  const [dashboardLoading, setDashboardLoading] = useState(true)
  const [dashboardError, setDashboardError] = useState('')
  const [dashboardRefresh, setDashboardRefresh] = useState(0)

  useEffect(() => {
    let active = true
    setDashboardLoading(true)
    setDashboardError('')
    getDashboard()
      .then((data) => { if (active) setDashboard(data) })
      .catch(() => {
        if (active) setDashboardError('Dashboard statistics are unavailable. Check the backend connection and retry.')
      })
      .finally(() => { if (active) setDashboardLoading(false) })
    return () => { active = false }
  }, [dashboardRefresh, history])

  const metrics = [
    { label: 'URLs scanned', value: formatMetric(dashboard?.total_scans, dashboardLoading, dashboardError), detail: 'Stored reports', icon: Globe2, color: 'green' },
    { label: 'Low risk', value: formatMetric(dashboard?.low_risk, dashboardLoading, dashboardError), detail: 'Scores 0–20', icon: ShieldCheck, color: 'green' },
    { label: 'Suspicious', value: formatMetric(dashboard?.suspicious, dashboardLoading, dashboardError), detail: 'Scores 41–60', icon: TriangleAlert, color: 'amber' },
    { label: 'High & critical', value: formatMetric(dashboard ? dashboard.high_risk + dashboard.critical_risk : undefined, dashboardLoading, dashboardError), detail: 'Scores above 60', icon: ShieldAlert, color: 'red' },
  ]
  const chartData = dashboard?.trend?.map((item) => ({
    day: item.day.slice(5),
    safe: item.low,
    suspicious: item.suspicious,
    high: item.high + item.critical,
  })) ?? []

  function quickScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const input = url.trim()
    const normalized = /^https?:\/\//i.test(input) ? input : `https://${input}`
    if (!input || !isValidHttpUrl(normalized)) {
      setError('Enter a valid website address, such as example.com.')
      return
    }
    setError('')
    setDraftUrl(normalized)
    navigate('/scanner')
  }

  return (
    <motion.div className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <div className="page-heading overview-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" /> SECURITY OVERVIEW</div><h1>PhishGuard AI Security Dashboard</h1><p>Review stored assessments and request URL analysis with transparent backend evidence.</p></div>
        <div className="heading-date"><span className={dashboardError ? 'status-dot offline' : 'status-dot'} /> {dashboardError ? 'Backend unavailable' : dashboardLoading ? 'Loading backend data' : 'Backend data'} <span className="date-divider" /> Today, {today}</div>
      </div>

      {(dashboardError || historyError) && <div className="intel-live-notice warning" role="alert"><span>{dashboardError || historyError}</span>{dashboardError && <button className="text-button" type="button" onClick={() => setDashboardRefresh((value) => value + 1)}>Retry dashboard</button>}</div>}

      <form className="quick-scan-panel" onSubmit={quickScan}>
        <div className="quick-scan-copy">
          <div className="quick-scan-icon"><ScanLine size={18} /></div>
          <div><strong>Quick scan</strong><span>Check a URL with backend analysis</span></div>
        </div>
        <div className="quick-input-wrap">
          <Search size={16} />
          <input value={url} maxLength={2048} onChange={(event) => { setUrl(event.target.value); setError('') }} placeholder="Paste a website URL to analyze..." aria-label="Website URL to scan" aria-invalid={Boolean(error)} aria-describedby={error ? 'quick-scan-error' : undefined} />
          <button type="submit" className="button button-primary">Scan URL <ArrowRight size={15} /></button>
        </div>
        {error && <span id="quick-scan-error" className="form-error quick-error" role="alert">{error}</span>}
      </form>

      <div className="metric-grid">
        {metrics.map((metric, index) => {
          const Icon = metric.icon
          return (
            <motion.article key={metric.label} className="metric-card" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: index * 0.055 }}>
              <div className="metric-top"><span>{metric.label}</span><span className={`metric-icon ${metric.color}`}><Icon size={17} /></span></div>
                <div className="metric-value">{metric.value}</div>
                <div className="metric-bottom"><span>{metric.detail}</span><span className="metric-change">{dashboardLoading ? 'Loading' : dashboardError ? 'Unavailable' : 'Backend'}</span></div>
            </motion.article>
          )
        })}
      </div>

      <div className="overview-main-grid">
        <section className="surface trend-panel">
          <div className="section-heading">
            <div><h2>Threat detection trend</h2><p>Activity across stored scan dates <span className="demo-tag">BACKEND DATA</span></p></div>
            <span className="select-button">Last 7 days</span>
          </div>
          <div className="chart-legend">
            <span><i className="legend-dot safe" />Low risk</span><span><i className="legend-dot suspicious" />Suspicious</span><span><i className="legend-dot high" />High risk</span>
          </div>
          {dashboardLoading ? <div className="dashboard-placeholder" role="status">Loading stored scan activity…</div> : dashboardError ? <div className="dashboard-placeholder">Trend data is unavailable.</div> : !chartData.length ? <div className="dashboard-placeholder">No stored scans are available for this trend yet.</div> : <div className="chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} barGap={5} barCategoryGap="33%">
                <CartesianGrid vertical={false} stroke="rgba(139,160,169,.11)" strokeDasharray="3 5" />
                <XAxis dataKey="day" axisLine={false} tickLine={false} tick={{ fill: '#819096', fontSize: 11 }} dy={10} />
                <Tooltip cursor={{ fill: 'rgba(255,255,255,.025)' }} contentStyle={{ background: '#111b20', border: '1px solid #26353b', borderRadius: 9, color: '#edf2f1', fontSize: 12 }} />
                <Bar dataKey="safe" name="Low risk" stackId="a" fill="#39bd88" radius={[0, 0, 3, 3]} />
                <Bar dataKey="suspicious" name="Suspicious" stackId="a" fill="#e9ae56" />
                <Bar dataKey="high" name="High risk" stackId="a" fill="#e56d67" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>}
          <div className="chart-footnote"><Sparkles size={13} /> Counts reflect stored assessments; they do not establish future threat prevalence.</div>
        </section>

        <section className="surface activity-panel">
          <div className="section-heading">
            <div><h2>Recent scan activity</h2><p>Latest URLs checked in this workspace</p></div>
            <button type="button" className="text-button" onClick={() => navigate('/history')}>View all <ArrowRight size={14} /></button>
          </div>
          {historyLoading ? <div className="dashboard-placeholder" role="status">Loading recent scans…</div> : historyError ? <div className="dashboard-placeholder">Recent scan history is unavailable.</div> : <RecentActivity items={history} />}
          <button className="activity-footer-link" onClick={() => navigate('/scanner')}><span className="small-plus">+</span> Start a new scan</button>
        </section>
      </div>

      <div className="demo-disclaimer"><ShieldCheck size={14} /><span><strong>Safety boundary.</strong> Metrics come from stored backend scans; submitted destinations are not fetched or executed. A low-risk result is not a guarantee of safety.</span></div>
    </motion.div>
  )
}
