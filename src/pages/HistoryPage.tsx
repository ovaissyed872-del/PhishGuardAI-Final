import { useMemo, useState } from 'react'
import { motion } from 'framer-motion'
import { ArrowUpRight, Clock3, ExternalLink, Search, Trash2 } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { useAppContext } from '../context/AppContext'
import type { RiskLevel } from '../types'

type HistoryFilter = 'all' | RiskLevel

function formattedDate(value: string) {
  return new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }).format(new Date(value))
}

export default function HistoryPage() {
  const { history, historyError, historyLoading, refreshHistory, removeScan, setCurrentReport, setDraftUrl } = useAppContext()
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<HistoryFilter>('all')
  const navigate = useNavigate()
  const items = useMemo(() => history.filter((item) => item.hostname.toLowerCase().includes(query.toLowerCase()) && (filter === 'all' || item.verdict === filter)), [filter, history, query])

  function viewReport(item: (typeof history)[number]) {
    setCurrentReport(item)
    setDraftUrl(item.url)
    navigate('/scanner')
  }

  return (
    <motion.div className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" /> AUDIT TRAIL</div><h1>Scan history</h1><p>Review and manage persistent backend URL analyses.</p></div>
        <span className="data-source-chip"><Clock3 size={14} /> Stored in SQLite</span>
      </div>

      <div className="history-summary-row"><div className="history-count"><strong>{historyLoading ? '—' : historyError ? 'Unavailable' : history.length}</strong><span>saved reports</span></div><div className="history-safety"><span className="demo-tag">SQL STORAGE</span><span>History is persisted by the FastAPI backend.</span></div></div>
      {historyError && <div className="intel-live-notice warning" role="alert"><span>{historyError}</span><button type="button" className="text-button" onClick={() => void refreshHistory()}>Retry</button></div>}
      <section className="surface history-table-panel">
        <div className="history-toolbar">
          <div><h2>Recent scans</h2><p>Searches the latest 100 stored reports</p></div>
          <div className="table-actions">
            <label className="table-search"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search hostname..." aria-label="Search scan history" /></label>
            <select className="filter-select" value={filter} onChange={(event) => setFilter(event.target.value as HistoryFilter)} aria-label="Filter scan results">
              <option value="all">All verdicts</option><option value="low">Low risk</option><option value="suspicious">Suspicious</option><option value="high">High risk</option>
              <option value="moderate">Moderate risk</option><option value="critical">Critical risk</option><option value="inconclusive">Inconclusive</option>
            </select>
          </div>
        </div>
        <div className="table-overflow">
          <table className="data-table history-table">
            <thead><tr><th>SCANNED URL</th><th>DATE & TIME</th><th>RISK SCORE</th><th>VERDICT</th><th>REPORT</th><th /></tr></thead>
            <tbody>{!historyLoading && items.map((item) => <tr key={item.id}>
              <td><span className="history-domain"><strong>{item.hostname}</strong><small>{item.url}</small></span></td>
              <td>{formattedDate(item.scannedAt)}</td>
              <td><span className={`table-score ${item.verdict}`}>{item.riskScore}<small>/100</small></span></td>
              <td><span className={`risk-pill ${item.verdict}`}>{item.verdict === 'low' ? 'Low risk' : item.verdict === 'high' ? 'High risk' : item.verdict === 'critical' ? 'Critical risk' : item.verdict === 'moderate' ? 'Moderate risk' : item.verdict === 'inconclusive' ? 'Inconclusive' : 'Suspicious'}</span></td>
              <td><button className="view-report-button" onClick={() => viewReport(item)}>View report <ExternalLink size={13} /></button></td>
              <td><button className="table-icon-button" onClick={() => removeScan(item.id)} aria-label={`Delete scan for ${item.hostname}`} title="Delete scan"><Trash2 size={15} /></button></td>
            </tr>)}</tbody>
          </table>
          {historyLoading ? <div className="history-empty" role="status">Loading scan history…</div> : !historyError && !items.length && <div className="history-empty"><div className="empty-shield"><Search size={21} /></div><strong>{history.length ? 'No matching scans' : 'No scan history yet'}</strong><span>{history.length ? 'Try another search or filter.' : 'Run a URL analysis to see saved reports here.'}</span>{!history.length && <button className="text-button" onClick={() => navigate('/scanner')}>Go to URL scanner <ArrowUpRight size={14} /></button>}</div>}
        </div>
        <div className="table-bottom"><span>{historyLoading ? 'Loading reports' : historyError ? 'Report count unavailable' : `Showing ${items.length} of ${history.length} loaded scans`}</span><span><span className="footer-dot" /> Saved in SQLite</span></div>
      </section>
      <div className="demo-disclaimer"><span className="demo-tag">BACKEND STORAGE</span><span>Reports reflect the evidence returned by the actual backend assessment.</span></div>
    </motion.div>
  )
}
