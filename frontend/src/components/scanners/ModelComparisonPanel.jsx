import { CheckCircle2, Cpu, GitCompare } from 'lucide-react'
import VerdictBadge from '../common/VerdictBadge'

function ModelRow({ label, detail, isPrimary }) {
  if (!detail) return null
  const phishPct = (detail.phishing_probability * 100).toFixed(2)
  const legitPct = (detail.legitimate_probability * 100).toFixed(2)

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-sm font-medium text-white">{label}</span>
          {isPrimary && (
            <span className="rounded-md bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-cyan-300 ring-1 ring-cyan-500/30">
              Selected
            </span>
          )}
        </div>
        <VerdictBadge verdict={detail.prediction} />
      </div>

      <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
        <div className="rounded-lg bg-slate-900/90 px-3 py-2">
          <span className="text-slate-400">Phishing: </span>
          <span className="font-mono font-semibold text-rose-300">{phishPct}%</span>
        </div>
        <div className="rounded-lg bg-slate-900/90 px-3 py-2">
          <span className="text-slate-400">Legitimate: </span>
          <span className="font-mono font-semibold text-emerald-300">{legitPct}%</span>
        </div>
      </div>
    </div>
  )
}

/**
 * Displays side-by-side Random Forest and XGBoost predictions for URL scans.
 */
function ModelComparisonPanel({ models }) {
  if (!models) return null

  return (
    <div className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-cyan-400" />
          <h3 className="text-base font-semibold text-white">Model Comparison</h3>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${
            models.models_agree
              ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
              : 'bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30'
          }`}
        >
          {models.models_agree ? (
            <>
              <CheckCircle2 className="h-3.5 w-3.5" />
              Models Agree
            </>
          ) : (
            <>
              <GitCompare className="h-3.5 w-3.5" />
              Models Diverge
            </>
          )}
        </span>
      </div>

      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <ModelRow
          label="XGBoost Classifier"
          detail={models.xgboost}
          isPrimary={models.selected_model === 'XGBClassifier'}
        />
        <ModelRow
          label="Random Forest"
          detail={models.random_forest}
          isPrimary={models.selected_model === 'RandomForestClassifier'}
        />
      </div>
    </div>
  )
}

export default ModelComparisonPanel
