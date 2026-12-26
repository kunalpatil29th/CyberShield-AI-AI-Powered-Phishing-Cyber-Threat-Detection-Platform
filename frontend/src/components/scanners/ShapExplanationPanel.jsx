import { ArrowDownRight, ArrowUpRight, Info, Sparkles } from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

function ContributionList({ title, items, variant }) {
  const isRisk = variant === 'risk'
  const Icon = isRisk ? ArrowUpRight : ArrowDownRight
  const badgeClass = isRisk
    ? 'bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/30'
    : 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/65 p-4">
      <h4 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
        <Icon className={`h-4 w-4 ${isRisk ? 'text-rose-400' : 'text-emerald-400'}`} />
        {title}
      </h4>

      {items.length === 0 ? (
        <p className="mt-3 text-xs text-slate-500">No features in this direction.</p>
      ) : (
        <ul className="mt-3 space-y-2.5">
          {items.slice(0, 5).map((item) => (
            <li
              key={item.feature}
              className="rounded-lg border border-slate-800/80 bg-slate-900/70 p-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-white">{item.label}</span>
                <span className={`rounded-md px-2 py-0.5 font-mono text-[11px] ${badgeClass}`}>
                  {item.shap_value > 0 ? '+' : ''}
                  {item.shap_value.toFixed(3)}
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">{item.explanation}</p>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/**
 * Renders SHAP feature attributions, readable user summary, Recharts chart, and non-proof disclaimer.
 */
function ShapExplanationPanel({ explanation }) {
  if (!explanation) return null

  const chartData = (explanation.top_features || []).map((item) => ({
    name: item.label.length > 26 ? `${item.label.slice(0, 24)}…` : item.label,
    fullLabel: item.label,
    shapValue: Number(item.shap_value.toFixed(4)),
    featureValue: item.value,
  }))

  return (
    <section
      aria-label="SHAP Explainable AI analysis"
      className="space-y-5 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 sm:p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-violet-400" />
          <h3 className="text-base font-semibold text-white">
            Explainable AI (SHAP Feature Attribution)
          </h3>
        </div>
        <span className="rounded-md bg-violet-500/15 px-2.5 py-1 font-mono text-[11px] text-violet-300 ring-1 ring-violet-500/30">
          {explanation.model_name} · Base {(explanation.base_probability * 100).toFixed(1)}%
        </span>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-950/75 p-4 text-sm leading-relaxed text-slate-200">
        {explanation.summary}
      </div>

      {chartData.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span>Top Feature Contributions (Log-Odds SHAP Impact)</span>
            <span>Positive = Higher Risk · Negative = Lower Risk</span>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 4, right: 20, left: 10, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={165}
                  stroke="#cbd5e1"
                  fontSize={11}
                />
                <ReferenceLine x={0} stroke="#64748b" />
                <Tooltip
                  formatter={(value) => [value, 'SHAP Impact']}
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.75rem',
                    color: '#f8fafc',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="shapValue" radius={[4, 4, 4, 4]}>
                  {chartData.map((entry) => (
                    <Cell
                      key={entry.fullLabel}
                      fill={entry.shapValue >= 0 ? '#f43f5e' : '#10b981'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <ContributionList
          title="Risk-Increasing Signals (+SHAP)"
          items={explanation.positive_contributions || []}
          variant="risk"
        />
        <ContributionList
          title="Risk-Lowering Signals (-SHAP)"
          items={explanation.negative_contributions || []}
          variant="safe"
        />
      </div>

      <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/25 bg-amber-500/10 px-4 py-3 text-xs text-amber-100/90">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
        <span>{explanation.disclaimer}</span>
      </div>
    </section>
  )
}

export default ShapExplanationPanel
