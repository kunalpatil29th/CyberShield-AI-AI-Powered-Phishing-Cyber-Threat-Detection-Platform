import {
  History,
  LayoutDashboard,
  Link2,
  Lock,
  LogOut,
  MailWarning,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react'

export const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'url-scanner', label: 'URL Scanner', icon: Link2 },
  { id: 'email-scanner', label: 'Email Scanner', icon: MailWarning },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
]

function SidebarContent({ activePage, onSelectPage, onClose, user, onLogout }) {
  return (
    <div className="flex h-full flex-col justify-between bg-slate-900/95 px-4 py-5">
      <div>
        <div className="flex items-center justify-between px-2">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-500/30">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <div className="text-base font-semibold tracking-tight text-white">
                CyberShield AI
              </div>
              <div className="text-[11px] text-slate-400">
                Threat Detection Suite
              </div>
            </div>
          </div>

          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close navigation menu"
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>

        <div className="mt-7">
          <p className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Security Console
          </p>
          <nav aria-label="Primary navigation" className="mt-2 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon
              const isActive = activePage === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectPage(item.id)
                    if (onClose) onClose()
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
                      : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              )
            })}
          </nav>
        </div>
      </div>

      <div className="space-y-3">
        {user && (
          <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3">
            <div className="truncate text-xs font-medium text-white">{user.full_name}</div>
            <div className="truncate text-[11px] text-slate-400">{user.email}</div>
            <div className="mt-2 flex items-center justify-between">
              <span className="rounded-md bg-cyan-500/15 px-2 py-0.5 text-[10px] font-medium uppercase text-cyan-300">
                {user.role}
              </span>
              <button
                type="button"
                onClick={() => {
                  onLogout()
                  if (onClose) onClose()
                }}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-rose-300 hover:text-rose-200"
              >
                <LogOut className="h-3 w-3" />
                Sign out
              </button>
            </div>
          </div>
        )}

        <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-3.5">
          <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
            <Lock className="h-3.5 w-3.5" />
            <span>Static Analysis Policy</span>
          </div>
          <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
            Submitted URLs and email payloads are never fetched, rendered, or executed.
          </p>
        </div>
      </div>
    </div>
  )
}

/**
 * Responsive sidebar: persistent rail on desktop, slide-over drawer on mobile/tablet.
 */
function Sidebar({ activePage, onSelectPage, mobileOpen, onCloseMobile, user, onLogout }) {
  return (
    <>
      <aside className="hidden w-64 shrink-0 border-r border-slate-800/90 lg:block">
        <div className="sticky top-0 h-screen">
          <SidebarContent activePage={activePage} onSelectPage={onSelectPage} user={user} onLogout={onLogout} />
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full w-72 max-w-[85vw] border-r border-slate-800">
            <SidebarContent
              activePage={activePage}
              onSelectPage={onSelectPage}
              onClose={onCloseMobile}
              user={user}
              onLogout={onLogout}
            />
          </aside>
        </div>
      )}
    </>
  )
}

export default Sidebar
