import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import { AppContext } from './context/AppContext'
import type { ScanResult } from './types'
import { clearScanHistory, deleteScan, getScanHistory } from './services/api'

const OverviewPage = lazy(() => import('./pages/OverviewPage'))
const ScannerPage = lazy(() => import('./pages/ScannerPage'))
const IntelligencePage = lazy(() => import('./pages/IntelligencePage'))
const HistoryPage = lazy(() => import('./pages/HistoryPage'))
const SettingsPage = lazy(() => import('./pages/SettingsPage'))

export default function App() {
  const [history, setHistory] = useState<ScanResult[]>([])
  const [historyLoading, setHistoryLoading] = useState(true)
  const [historyError, setHistoryError] = useState<string | null>(null)
  const [currentReport, setCurrentReport] = useState<ScanResult | null>(null)
  const [draftUrl, setDraftUrl] = useState('')

  const refreshHistory = useCallback(async () => {
    setHistoryLoading(true)
    setHistoryError(null)
    try {
      const response = await getScanHistory()
      setHistory(response.items)
    } catch {
      setHistoryError('Scan history could not be loaded. Check the backend connection and retry.')
    } finally {
      setHistoryLoading(false)
    }
  }, [])

  useEffect(() => {
    void refreshHistory()
  }, [refreshHistory])

  const addScan = useCallback((result: ScanResult) => {
    setHistory((items) => [result, ...items.filter((item) => item.id !== result.id)])
    setHistoryError(null)
    setCurrentReport(result)
  }, [])

  const removeScan = useCallback((id: string) => {
    setHistoryError(null)
    void deleteScan(id)
      .then(() => {
        setHistory((items) => items.filter((item) => item.id !== id))
        setCurrentReport((report) => report?.id === id ? null : report)
      })
      .catch(() => setHistoryError('The scan report could not be deleted. Check the backend connection and try again.'))
  }, [])

  const clearHistory = useCallback(() => {
    setHistoryError(null)
    void clearScanHistory()
      .then(() => {
        setHistory([])
        setCurrentReport(null)
      })
      .catch(() => setHistoryError('Scan history could not be cleared. Check the backend connection and try again.'))
  }, [])

  const contextValue = useMemo(() => ({
    history,
    historyLoading,
    historyError,
    refreshHistory,
    addScan,
    removeScan,
    clearHistory,
    currentReport,
    setCurrentReport,
    draftUrl,
    setDraftUrl,
  }), [addScan, clearHistory, currentReport, draftUrl, history, historyError, historyLoading, refreshHistory, removeScan])

  return (
    <AppContext.Provider value={contextValue}>
      <Routes>
        <Route element={<AppLayout />}>
          <Route index element={<Suspense fallback={<RouteLoading />}><OverviewPage /></Suspense>} />
          <Route path="scanner" element={<Suspense fallback={<RouteLoading />}><ScannerPage /></Suspense>} />
          <Route path="intelligence" element={<Suspense fallback={<RouteLoading />}><IntelligencePage /></Suspense>} />
          <Route path="history" element={<Suspense fallback={<RouteLoading />}><HistoryPage /></Suspense>} />
          <Route path="settings" element={<Suspense fallback={<RouteLoading />}><SettingsPage /></Suspense>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </AppContext.Provider>
  )
}

function RouteLoading() {
  return <div className="route-loading" role="status" aria-live="polite">Loading section…</div>
}
