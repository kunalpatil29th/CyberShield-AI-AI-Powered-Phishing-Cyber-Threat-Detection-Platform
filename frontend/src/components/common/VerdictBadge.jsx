/**
 * Consistent risk/verdict badge supporting both title-case and lowercase API verdicts.
 */
const VERDICT_STYLES = {
  phishing: 'bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/30',
  'high risk': 'bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/30',
  suspicious: 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30',
  'medium risk': 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30',
  legitimate: 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30',
  'low risk': 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30',
}

function formatLabel(verdict) {
  if (!verdict) return 'Unknown'
  return String(verdict)
    .split(' ')
    .map((part) => (part ? part.charAt(0).toUpperCase() + part.slice(1) : ''))
    .join(' ')
}

function VerdictBadge({ verdict }) {
  const normalized = String(verdict || '').trim().toLowerCase()
  const style = VERDICT_STYLES[normalized] || 'bg-slate-800 text-slate-300 ring-1 ring-slate-700'

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${style}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {formatLabel(verdict)}
    </span>
  )
}

export default VerdictBadge
