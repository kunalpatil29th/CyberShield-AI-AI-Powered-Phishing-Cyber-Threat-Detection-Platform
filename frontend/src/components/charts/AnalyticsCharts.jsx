import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

const RISK_COLORS = {
  phishing: '#f43f5e',
  suspicious: '#f59e0b',
  legitimate: '#10b981',
}

const VECTOR_COLORS = {
  url: '#22d3ee',
  email: '#a78bfa',
}

const TOOLTIP_STYLE = {
  backgroundColor: '#0f172a',
  borderColor: '#334155',
  borderRadius: '0.75rem',
  color: '#f8fafc',
}

/**
 * Recharts donut chart displaying real Risk Distribution (Phishing, Suspicious, Low Risk).
 */
export function RiskDistributionChart({ data = [] }) {
  const total = data.reduce((sum, item) => sum + (item.value || 0), 0)

  return (
    <div className="flex h-full flex-col rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
      <div>
        <h3 className="text-base font-semibold text-white">Risk Distribution</h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Phishing, suspicious, and low-risk breakdown across your scans
        </p>
      </div>

      {total === 0 ? (
        <div className="mt-6 flex flex-1 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-950/50 p-8 text-center text-xs text-slate-500">
          No scan classifications recorded yet.
        </div>
      ) : (
        <div className="mt-4 h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data}
                dataKey="value"
                nameKey="name"
                cx="50%"
                cy="50%"
                innerRadius={52}
                outerRadius={78}
                paddingAngle={3}
                stroke="none"
              >
                {data.map((entry) => (
                  <Cell
                    key={entry.key || entry.name}
                    fill={RISK_COLORS[entry.key] || '#64748b'}
                  />
                ))}
              </Pie>
              <Tooltip contentStyle={TOOLTIP_STYLE} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      )}

      <div className="mt-3 space-y-2">
        {data.map((item) => {
          const pct = total > 0 ? ((item.value / total) * 100).toFixed(1) : '0.0'
          const color = RISK_COLORS[item.key] || '#64748b'
          return (
            <div
              key={item.key || item.name}
              className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: color }} />
                <span className="font-medium text-slate-200">{item.name}</span>
              </div>
              <span className="font-mono text-slate-300">
                {item.value} ({pct}%)
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}

/**
 * Recharts bar chart displaying URL vs. Email scan distribution.
 */
export function VectorDistributionChart({ data = [] }) {
  const total = data.reduce((sum, item) => sum + (item.value || 0), 0)

  return (
    <div className="flex h-full flex-col rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
      <div>
        <h3 className="text-base font-semibold text-white">URL / Email Distribution</h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Volume comparison between static URL and plain-text email scans
        </p>
      </div>

      {total === 0 ? (
        <div className="mt-6 flex flex-1 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-950/50 p-8 text-center text-xs text-slate-500">
          No URL or email scans recorded yet.
        </div>
      ) : (
        <div className="mt-4 h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Bar dataKey="value" name="Scans" radius={[8, 8, 0, 0]} maxBarSize={64}>
                {data.map((entry) => (
                  <Cell
                    key={entry.key || entry.name}
                    fill={VECTOR_COLORS[entry.key] || '#22d3ee'}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      <div className="mt-3 grid grid-cols-2 gap-2">
        {data.map((item) => {
          const pct = total > 0 ? ((item.value / total) * 100).toFixed(1) : '0.0'
          const color = VECTOR_COLORS[item.key] || '#22d3ee'
          return (
            <div
              key={item.key || item.name}
              className="flex items-center justify-between rounded-lg bg-slate-950/60 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: color }} />
                <span className="font-medium text-slate-200">{item.name}</span>
              </div>
              <span className="font-mono text-slate-300">
                {item.value} ({pct}%)
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}

/**
 * Recharts area chart displaying daily URL vs. Email scan trends.
 */
export function DailyTrendsChart({ data = [], days = 14 }) {
  const totalInWindow = data.reduce((sum, pt) => sum + (pt.total_scans || 0), 0)

  return (
    <div className="flex h-full flex-col rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-base font-semibold text-white">Daily Scan Trends</h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Last {days} days (UTC) · URL vs. Email inspection volume
          </p>
        </div>
        <span className="rounded-md bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-300 ring-1 ring-slate-800">
          {totalInWindow} in window
        </span>
      </div>

      {data.length === 0 ? (
        <div className="mt-6 flex flex-1 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-950/50 p-10 text-center text-xs text-slate-500">
          No trend data available.
        </div>
      ) : (
        <div className="mt-4 h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data}>
              <defs>
                <linearGradient id="liveUrlFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="liveEmailFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#a78bfa" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#a78bfa" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="label" stroke="#94a3b8" fontSize={11} />
              <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Area
                type="monotone"
                dataKey="url_scans"
                name="URL Scans"
                stroke="#22d3ee"
                strokeWidth={2}
                fill="url(#liveUrlFill)"
              />
              <Area
                type="monotone"
                dataKey="email_scans"
                name="Email Scans"
                stroke="#a78bfa"
                strokeWidth={2}
                fill="url(#liveEmailFill)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}
