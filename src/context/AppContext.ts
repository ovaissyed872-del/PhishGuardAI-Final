import { createContext, useContext } from 'react'
import type { Dispatch, SetStateAction } from 'react'
import type { ScanResult } from '../types'

export interface AppContextValue {
  history: ScanResult[]
  historyLoading: boolean
  historyError: string | null
  refreshHistory: () => Promise<void>
  addScan: (result: ScanResult) => void
  removeScan: (id: string) => void
  clearHistory: () => void
  currentReport: ScanResult | null
  setCurrentReport: Dispatch<SetStateAction<ScanResult | null>>
  draftUrl: string
  setDraftUrl: Dispatch<SetStateAction<string>>
}

export const AppContext = createContext<AppContextValue | null>(null)

export function useAppContext(): AppContextValue {
  const context = useContext(AppContext)
  if (!context) throw new Error('useAppContext must be used inside AppContext.Provider')
  return context
}
