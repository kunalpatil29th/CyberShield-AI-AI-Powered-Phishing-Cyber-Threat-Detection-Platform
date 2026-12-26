function formatFeatureName(key) {
  return key
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

function formatFeatureValue(value) {
  if (typeof value !== 'number') return String(value)
  if (Number.isInteger(value)) return String(value)
  return value.toFixed(4)
}

/**
 * Responsive grid displaying static extracted URL or Email features from the API.
 */
function ExtractedFeaturesGrid({ title = 'Extracted Static Features', features }) {
  const entries = Object.entries(features || {})
  if (entries.length === 0) return null

  return (
    <section className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-base font-semibold text-white">{title}</h3>
        <span className="text-xs text-slate-400">{entries.length} indicators</span>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
        {entries.map(([key, val]) => (
          <div
            key={key}
            className="rounded-xl border border-slate-800 bg-slate-950/65 px-3.5 py-2.5"
          >
            <div className="truncate text-[11px] text-slate-400" title={key}>
              {formatFeatureName(key)}
            </div>
            <div className="mt-1 font-mono text-sm font-semibold text-slate-100">
              {formatFeatureValue(val)}
            </div>
          </div>
        ))}
      </div>
    </section>
  )
}

export default ExtractedFeaturesGrid
