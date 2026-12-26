import { useCallback, useEffect, useState } from 'react'
import { fetchHealthStatus } from './api/client'
import ProtectedRoute from './components/layout/ProtectedRoute'
import Sidebar from './components/layout/Sidebar'
import TopNav from './components/layout/TopNav'
import { useAuth } from './context/AuthContext'
import DashboardPage from './pages/DashboardPage'
import EmailScannerPage from './pages/EmailScannerPage'
import HistoryPage from './pages/HistoryPage'
import ScanDetailPage from './pages/ScanDetailPage'
import SettingsPage from './pages/SettingsPage'
import UrlScannerPage from './pages/UrlScannerPage'

const VALID_PAGES = new Set([
  'dashboard',
  'url-scanner',
  'email-scanner',
  'history',
  'settings',
])

function getInitialPage() {
  const hashPage = window.location.hash.replace('#', '').trim()
  return VALID_PAGES.has(hashPage) ? hashPage : 'dashboard'
}

function AuthenticatedShell() {
  const { user, logout } = useAuth()
  const [activePage, setActivePage] = useState(getInitialPage)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [health, setHealth] = useState(null)
  const [healthError, setHealthError] = useState('')
  const [healthLoading, setHealthLoading] = useState(true)
  const [selectedScanDetail, setSelectedScanDetail] = useState(null)

  const navigateTo = useCallback((pageId) => {
    const nextPage = VALID_PAGES.has(pageId) ? pageId : 'dashboard'
    setSelectedScanDetail(null)
    setActivePage(nextPage)
    window.location.hash = nextPage
  }, [])

  useEffect(() => {
    const handleHashChange = () => {
      setActivePage(getInitialPage())
    }
    window.addEventListener('hashchange', handleHashChange)
    return () => window.removeEventListener('hashchange', handleHashChange)
  }, [])

  const checkBackend = useCallback(async () => {
    setHealthLoading(true)
    setHealthError('')
    try {
      const data = await fetchHealthStatus()
      setHealth(data)
    } catch (err) {
      setHealth(null)
      setHealthError(
        err?.response?.data?.detail || err?.message || 'Backend unreachable',
      )
    } finally {
      setHealthLoading(false)
    }
  }, [])

  useEffect(() => {
    checkBackend()
  }, [checkBackend])

  const renderPage = () => {
    switch (activePage) {
      case 'url-scanner':
        return <UrlScannerPage />
      case 'email-scanner':
        return <EmailScannerPage />
      case 'history':
        return selectedScanDetail ? (
          <ScanDetailPage
            scanType={selectedScanDetail.scanType}
            scanId={selectedScanDetail.scanId}
            onBack={() => setSelectedScanDetail(null)}
          />
        ) : (
          <HistoryPage onSelectScan={setSelectedScanDetail} />
        )
      case 'settings':
        return (
          <SettingsPage
            health={health}
            healthLoading={healthLoading}
            healthError={healthError}
            onRefreshHealth={checkBackend}
          />
        )
      case 'dashboard':
      default:
        return (
          <DashboardPage
            onNavigate={navigateTo}
            onSelectScan={(detail) => {
              setSelectedScanDetail(detail)
              setActivePage('history')
              window.location.hash = 'history'
            }}
          />
        )
    }
  }

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <Sidebar
        activePage={activePage}
        onSelectPage={navigateTo}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        user={user}
        onLogout={logout}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopNav
          activePage={activePage}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onNavigate={navigateTo}
          health={health}
          healthLoading={healthLoading}
          healthError={healthError}
          onRefreshHealth={checkBackend}
          user={user}
          onLogout={logout}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {renderPage()}
        </main>
      </div>
    </div>
  )
}

function App() {
  return (
    <ProtectedRoute>
      <AuthenticatedShell />
    </ProtectedRoute>
  )
}

export default App
