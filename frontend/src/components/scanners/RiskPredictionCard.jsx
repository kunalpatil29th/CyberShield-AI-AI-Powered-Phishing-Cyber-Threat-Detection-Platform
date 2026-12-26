import { Clock, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react'
import VerdictBadge from '../common/VerdictBadge'

const RISK_THEME = {
  'High Risk': {
    border: 'border-rose-500/30',
    bar: 'bg-rose-500',
    text: 'text-rose-300',
    Icon: ShieldAlert,
  },
  'Medium Risk': {
    border: 'border-amber-500/30',
    bar: 'bg-amber-400',
    text: 'text-amber-300',
    Icon: ShieldQuestion,
  },
  'Low Risk': {
    border: 'border-emerald-500/30',
    bar: 'bg-emerald-500',
    text: 'text-emerald-300',
    Icon: ShieldCheck,
  },
}

/**
 * Displays ML prediction verdict, risk category, risk score, and probability split.
 */
function RiskPredictionCard({
  verdict,
  riskCategory,
  riskScore,
  prediction,
  probabilityScores,
  scanId,
  latencyMs,
  modelLabel,
}) {
  const theme = RISK_THEME[riskCategory] || RISK_THEME['Medium Risk']
  const RiskIcon = theme.Icon
  const phishPct = ((probabilityScores?.phishing ?? 0) * 100).toFixed(2)
  const legitPct = ((probabilityScores?.legitimate ?? 0) * 100).toFixed(2)

  return (
    <div className={`rounded-2xl border ${theme.border} bg-slate-900/80 p-5 sm:p-6`}>
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="flex items-start gap-3.5">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-slate-950 ring-1 ring-slate-800">
            <RiskIcon className={`h-6 w-6 ${theme.text}`} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-lg font-semibold text-white">{riskCategory}</h3>
              <VerdictBadge verdict={verdict} />
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Binary classification:{' '}
              <span className="font-mono font-medium text-slate-200">{prediction}</span>
              {modelLabel ? (
                <>
                  {' '}
                  · Model: <span className="font-mono text-cyan-300">{modelLabel}</span>
                </>
              ) : null}
            </p>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/75 px-4 py-2.5 text-left sm:text-right">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Risk Score</div>
          <div className={`font-mono text-2xl font-bold ${theme.text}`}>
            {Number(riskScore).toFixed(1)}
            <span className="text-sm font-normal text-slate-500"> / 100</span>
          </div>
        </div>
      </div>

      <div className="mt-5">
        <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className={`h-full rounded-full transition-all duration-500 ${theme.bar}`}
            style={{ width: `${Math.min(100, Math.max(0, Number(riskScore)))}%` }}
          />
        </div>
      </div>

      <div className="mt-5 grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-950/65 p-3.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Phishing Probability</span>
            <span className="font-mono font-semibold text-rose-300">{phishPct}%</span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-rose-500"
              style={{ width: `${Math.min(100, Math.max(0, Number(phishPct)))}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/65 p-3.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Legitimate Probability</span>
            <span className="font-mono font-semibold text-emerald-300">{legitPct}%</span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-emerald-500"
              style={{ width: `${Math.min(100, Math.max(0, Number(legitPct)))}%` }}
            />
          </div>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-[11px] text-slate-400">
        <span className="font-mono">Scan ID: {scanId}</span>
        {latencyMs != null && (
          <span className="inline-flex items-center gap-1">
            <Clock className="h-3 w-3 text-cyan-400" />
            Inference latency: {latencyMs} ms · Static analysis only
          </span>
        )}
      </div>
    </div>
  )
}

export default RiskPredictionCard
