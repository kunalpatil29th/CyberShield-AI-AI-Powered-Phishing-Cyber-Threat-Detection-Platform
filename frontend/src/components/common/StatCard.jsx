/**
 * Reusable KPI summary card for the cybersecurity dashboard.
 */
const ACCENT_CLASSES = {
  cyan: 'bg-cyan-500/15 text-cyan-400 ring-cyan-500/30',
  rose: 'bg-rose-500/15 text-rose-400 ring-rose-500/30',
  amber: 'bg-amber-500/15 text-amber-400 ring-amber-500/30',
  emerald: 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/30',
}

function StatCard({ title, value, subtitle, icon: Icon, accent = 'cyan', badgeText = null }) {
  const iconStyle = ACCENT_CLASSES[accent] || ACCENT_CLASSES.cyan

  return (
    <div className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 shadow-sm transition hover:border-slate-700">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              {title}
            </p>
            {badgeText && (
              <span className="rounded-md bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-400">
                {badgeText}
              </span>
            )}
          </div>
          <p className="mt-2.5 text-3xl font-semibold tracking-tight text-white">
            {value}
          </p>
          {subtitle && (
            <p className="mt-1.5 text-xs text-slate-400">{subtitle}</p>
          )}
        </div>
        {Icon && (
          <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ring-1 ${iconStyle}`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  )
}

export default StatCard
