import {
  Activity,
  CheckCircle2,
  Link2,
  LogOut,
  Menu,
  RefreshCw,
  UserCheck,
  XCircle,
} from 'lucide-react'

const PAGE_TITLES = {
  dashboard: {
    title: 'Security Dashboard',
    subtitle: 'Threat overview, distribution telemetry & recent scan activity',
  },
  'url-scanner': {
    title: 'Phishing URL Scanner',
    subtitle: 'Static lexical & structural URL inspection workspace',
  },
  'email-scanner': {
    title: 'Phishing Email Scanner',
    subtitle: 'Static email body & header threat inspection workspace',
  },
  history: {
    title: 'Scan History',
    subtitle: 'Searchable inspection archive & risk signal records',
  },
  settings: {
    title: 'Platform Settings',
    subtitle: 'Environment telemetry, preferences & analyst profile',
  },
}

/**
 * Top navigation bar with mobile drawer toggle, quick scan links, live API health, and user logout.
 */
function TopNav({
  activePage,
  onOpenMobileMenu,
  onNavigate,
  health,
  healthLoading,
  healthError,
  onRefreshHealth,
  user,
  onLogout,
}) {
  const meta = PAGE_TITLES[activePage] || PAGE_TITLES.dashboard

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
      <div className="flex items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700 hover:text-white lg:hidden"
          >
            <Menu className="h-5 w-5" />
          </button>

          <div className="min-w-0">
            <h1 className="truncate text-base font-semibold text-white sm:text-lg">
              {meta.title}
            </h1>
            <p className="hidden truncate text-xs text-slate-400 sm:block">
              {meta.subtitle}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          <button
            type="button"
            onClick={() => onNavigate('url-scanner')}
            className="hidden items-center gap-1.5 rounded-lg bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-300 ring-1 ring-cyan-500/30 transition hover:bg-cyan-500/25 sm:inline-flex"
          >
            <Link2 className="h-3.5 w-3.5" />
            New URL Scan
          </button>

          <div
            title={healthError || 'Live FastAPI backend health status'}
            className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs"
          >
            {healthLoading ? (
              <span className="flex items-center gap-1.5 text-amber-300">
                <Activity className="h-3.5 w-3.5 animate-pulse" />
                <span className="hidden md:inline">Checking API...</span>
              </span>
            ) : health ? (
              <span className="flex items-center gap-1.5 text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span className="hidden md:inline">API Online ({health.latencyMs} ms)</span>
                <span className="md:hidden">API OK</span>
              </span>
            ) : (
              <span className="flex items-center gap-1.5 text-rose-400">
                <XCircle className="h-3.5 w-3.5" />
                <span className="hidden md:inline">API Offline</span>
              </span>
            )}

            <button
              type="button"
              onClick={onRefreshHealth}
              disabled={healthLoading}
              aria-label="Refresh API health"
              className="text-slate-400 transition hover:text-white disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
            </button>
          </div>

          {user && (
            <div className="flex items-center gap-2">
              <div className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 xl:flex">
                <UserCheck className="h-3.5 w-3.5 text-cyan-400" />
                <span className="max-w-[140px] truncate">{user.full_name}</span>
              </div>
              <button
                type="button"
                onClick={onLogout}
                aria-label="Sign out"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-300"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Logout</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}

export default TopNav
