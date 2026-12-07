import { useEffect, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import {
  Activity, Command, LayoutDashboard, Menu, Search,
  Settings2, ShieldAlert, ShieldCheck, X,
} from 'lucide-react'
import { getHealth } from '../services/api'

const navigation = [
  { label: 'Overview', to: '/', icon: LayoutDashboard, end: true },
  { label: 'URL Scanner', to: '/scanner', icon: Search },
  { label: 'Threat Intelligence', to: '/intelligence', icon: ShieldAlert },
  { label: 'Scan History', to: '/history', icon: Activity },
  { label: 'Settings', to: '/settings', icon: Settings2 },
]

export default function AppLayout() {
  const [menuOpen, setMenuOpen] = useState(false)
  const [backendStatus, setBackendStatus] = useState<'checking' | 'available' | 'unavailable'>('checking')

  useEffect(() => {
    let active = true
    getHealth()
      .then(() => { if (active) setBackendStatus('available') })
      .catch(() => { if (active) setBackendStatus('unavailable') })
    return () => { active = false }
  }, [])

  return (
    <div className="app-shell">
      <aside id="main-navigation" className={`sidebar ${menuOpen ? 'sidebar-open' : ''}`}>
        <div className="brand-lockup">
          <div className="brand-mark"><ShieldCheck size={20} strokeWidth={2.2} /></div>
          <div>
            <div className="brand-name">PhishGuard<span> AI</span></div>
            <div className="brand-caption">THREAT PROTECTION</div>
          </div>
          <button className="icon-button mobile-close" onClick={() => setMenuOpen(false)} aria-label="Close navigation" aria-expanded={menuOpen} aria-controls="main-navigation"><X size={18} /></button>
        </div>

        <div className="workspace-switcher">
          <div className="workspace-avatar">PG</div>
          <div className="workspace-copy"><strong>PhishGuard AI</strong><span>Local workspace</span></div>
        </div>

        <div className="nav-label">WORKSPACE</div>
        <nav className="primary-nav" aria-label="Main navigation">
          {navigation.map(({ label, to, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} onClick={() => setMenuOpen(false)} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
              <Icon size={17} strokeWidth={1.8} /><span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="plan-card">
            <div className="plan-icon"><Command size={15} /></div>
            <div><strong>Security Workspace</strong><span>Local assessment</span></div>
          </div>
          <div className="user-row">
            <div className="user-avatar">PG</div>
            <div className="user-copy"><strong>Local user</strong><span>Single-user mode</span></div>
          </div>
        </div>
      </aside>

      {menuOpen && <button className="mobile-backdrop" onClick={() => setMenuOpen(false)} aria-label="Close menu" />}
      <main className="main-area">
        <header className="topbar">
          <button className="icon-button mobile-menu" onClick={() => setMenuOpen(true)} aria-label="Open navigation" aria-expanded={menuOpen} aria-controls="main-navigation"><Menu size={19} /></button>
          <div className="breadcrumb"><span>Workspace</span><span className="crumb-slash">/</span><strong>Security console</strong></div>
          <div className="topbar-actions">
            <div className="system-status" role="status" aria-live="polite">
              <span className={`status-dot ${backendStatus === 'unavailable' ? 'offline' : backendStatus === 'checking' ? 'checking' : ''}`} />
              {backendStatus === 'available' ? 'Backend reachable' : backendStatus === 'checking' ? 'Checking backend' : 'Backend unavailable'}
            </div>
            <div className="topbar-avatar">PG</div>
          </div>
        </header>
        <div className="page-wrap"><Outlet /></div>
        <footer className="app-footer">
          <span><span className="footer-dot" /> Demo environment</span>
          <span>PhishGuard AI <i>·</i> URL assessment workspace</span>
        </footer>
      </main>
    </div>
  )
}
