import { useEffect, useState } from 'react'
import { motion } from 'framer-motion'
import { Bell, Check, ChevronDown, Eye, Moon, ScanLine, ShieldAlert, Trash2 } from 'lucide-react'
import { useAppContext } from '../context/AppContext'

interface Preferences {
  theme: 'midnight' | 'dusk'
  reducedMotion: boolean
  showStageDetails: boolean
  notifyHighRisk: boolean
  threatDigest: boolean
}

const defaultPreferences: Preferences = {
  theme: 'midnight',
  reducedMotion: false,
  showStageDetails: true,
  notifyHighRisk: true,
  threatDigest: false,
}

function readPreferences(): Preferences {
  try {
    const stored = localStorage.getItem('phishguard-preferences')
    return stored ? { ...defaultPreferences, ...JSON.parse(stored) as Partial<Preferences> } : defaultPreferences
  } catch (error) {
    console.warn('Unable to read display preferences.', error)
    return defaultPreferences
  }
}

export default function SettingsPage() {
  const { history, historyError, clearHistory, refreshHistory } = useAppContext()
  const [preferences, setPreferences] = useState<Preferences>(readPreferences)

  useEffect(() => {
    document.documentElement.dataset.theme = preferences.theme
    document.documentElement.dataset.reducedMotion = String(preferences.reducedMotion)
    try {
      localStorage.setItem('phishguard-preferences', JSON.stringify(preferences))
    } catch (error) {
      console.warn('Unable to save display preferences.', error)
    }
  }, [preferences])

  function update<K extends keyof Preferences>(key: K, value: Preferences[K]) {
    setPreferences((current) => ({ ...current, [key]: value }))
  }

  function confirmClearHistory() {
    if (history.length === 0) return
    if (window.confirm(`Permanently clear ${history.length} saved scan report${history.length === 1 ? '' : 's'} from the backend?`)) clearHistory()
  }

  return (
    <motion.div className="page-content" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <div className="page-heading">
        <div><div className="eyebrow"><span className="eyebrow-line" /> PREFERENCES</div><h1>Settings</h1><p>Manage display, scan presentation, and local notification preferences.</p></div>
        <span className="settings-saved"><Check size={14} /> Saved automatically</span>
      </div>

      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings categories"><a className="selected" href="#appearance"><Moon size={16} /> Appearance</a><a href="#scanning"><ScanLine size={16} /> Scan preferences</a><a href="#notifications"><Bell size={16} /> Notifications</a><a href="#data"><Trash2 size={16} /> Data & privacy</a></nav>
        <div className="settings-sections">
          <section className="surface settings-section" id="appearance">
            <div className="settings-section-head"><div className="settings-section-icon"><Moon size={17} /></div><div><h2>Appearance</h2><p>Choose how the security console looks.</p></div></div>
            <div className="setting-row"><div><strong>Color theme</strong><span>Set the visual tone for your workspace.</span></div><label className="select-wrap"><select value={preferences.theme} onChange={(event) => update('theme', event.target.value as Preferences['theme'])}><option value="midnight">Midnight navy</option><option value="dusk">Dusk</option></select><ChevronDown size={14} /></label></div>
            <SettingToggle icon={<Eye size={16} />} title="Reduce motion" description="Limit non-essential transitions and animations." checked={preferences.reducedMotion} onChange={(value) => update('reducedMotion', value)} />
          </section>

          <section className="surface settings-section" id="scanning">
            <div className="settings-section-head"><div className="settings-section-icon"><ScanLine size={17} /></div><div><h2>Scan preferences</h2><p>Configure how backend scan stages are presented.</p></div></div>
            <SettingToggle icon={<ScanLine size={16} />} title="Show detection stage details" description="Display each individual analysis stage while a scan runs." checked={preferences.showStageDetails} onChange={(value) => update('showStageDetails', value)} />
            <div className="settings-info"><span className="demo-tag">LOCAL PREFERENCE</span><span>This controls presentation only; provider credentials and backend scan policy are configured server-side.</span></div>
          </section>

          <section className="surface settings-section" id="notifications">
            <div className="settings-section-head"><div className="settings-section-icon"><Bell size={17} /></div><div><h2>Notifications</h2><p>Manage local, in-product notification preferences.</p></div></div>
            <SettingToggle icon={<ShieldAlert size={16} />} title="High-risk scan alerts" description="Local preference for in-product high-risk alerts." checked={preferences.notifyHighRisk} onChange={(value) => update('notifyHighRisk', value)} />
            <SettingToggle icon={<Bell size={16} />} title="Threat intelligence digest" description="Local preference only; provider checks run during URL scans, not on a schedule." checked={preferences.threatDigest} onChange={(value) => update('threatDigest', value)} />
          </section>

          <section className="surface settings-section danger-zone" id="data">
            <div className="settings-section-head"><div className="settings-section-icon danger"><Trash2 size={17} /></div><div><h2>Data & privacy</h2><p>Manage scan reports stored by the backend.</p></div></div>
            <div className="setting-row danger-row"><div><strong>Clear scan history</strong><span>{history.length} saved backend reports. This action cannot be undone.</span></div><button className="button button-danger" onClick={confirmClearHistory} disabled={!history.length}><Trash2 size={14} /> Clear history</button></div>
            <div className="settings-info"><span className="demo-tag">URL PRIVACY</span><span>Scans are processed by the backend. Configured threat providers receive eligible URLs; query-bearing, credential-bearing, and token-like URL patterns are withheld. Scan reports are stored by the application database.</span></div>
          </section>
        </div>
        {historyError && <div className="intel-live-notice warning" role="alert"><span>{historyError}</span><button type="button" className="text-button" onClick={() => void refreshHistory()}>Retry</button></div>}
      </div>
    </motion.div>
  )
}

function SettingToggle({ icon, title, description, checked, onChange }: { icon: React.ReactNode; title: string; description: string; checked: boolean; onChange: (value: boolean) => void }) {
  return (
    <div className="setting-row"><div className="setting-title-wrap"><span className="setting-row-icon">{icon}</span><div><strong>{title}</strong><span>{description}</span></div></div>
      <button type="button" className={`toggle ${checked ? 'on' : ''}`} role="switch" aria-checked={checked} aria-label={title} onClick={() => onChange(!checked)}><span /></button>
    </div>
  )
}
