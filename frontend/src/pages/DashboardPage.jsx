import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  Eye,
  Loader2,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { extractApiErrorMessage } from '../api/authApi'
import { fetchAnalyticsOverview } from '../api/scanApi'
import {
  DailyTrendsChart,
  RiskDistributionChart,
  VectorDistributionChart,
} from '../components/charts/AnalyticsCharts'
import DataTable from '../components/common/DataTable'
import StatCard from '../components/common/StatCard'
import VerdictBadge from '../components/common/VerdictBadge'
import { formatTimestamp } from '../utils/formatters'

function pctShare(part, total) {
  if (!total) return '0.0% of scans'
  return `${((part / total) * 100).toFixed(1)}% of scans`
}

/**
 * Live Security Analytics Dashboard backed by PostgreSQL / FastAPI.
 */
function DashboardPage({ onNavigate, onSelectScan }) {
  const [days, setDays] = useState(14)
  const [analytics, setAnalytics] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState('')

  const loadAnalytics = useCallback(async () => {
    setIsLoading(true)
    setError('')
    try {
      const data = await fetchAnalyticsOverview({ days })
      setAnalytics(data)
    } catch (err) {
      setError(extractApiErrorMessage(err, 'Failed to load security analytics.'))
    } finally {
      setIsLoading(false)
    }
  }, [days])

  useEffect(() => {
    loadAnalytics()
  }, [loadAnalytics])

  const summary = analytics?.summary || {
    total_scans: 0,
    phishing_detections: 0,
    suspicious_detections: 0,
    low_risk_detections: 0,
    url_scans: 0,
    email_scans: 0,
  }

  const columns = [
    {
      key: 'target_preview',
      label: 'Inspected Target',
      render: (row) => (
        <div
          className="max-w-xs truncate font-mono text-xs text-slate-200"
          title={row.target_preview}
        >
          {row.target_preview}
        </div>
      ),
    },
    {
      key: 'scan_type',
      label: 'Vector',
      render: (row) => (
        <span className="rounded-md bg-slate-800 px-2 py-0.5 text-xs font-medium uppercase text-slate-300">
          {row.scan_type}
        </span>
      ),
    },
    {
      key: 'verdict',
      label: 'Verdict',
      render: (row) => <VerdictBadge verdict={row.verdict} />,
    },
    {
      key: 'risk_score',
      label: 'Risk Score',
      render: (row) => (
        <span className="font-mono text-xs text-slate-200">
          {Number(row.risk_score).toFixed(1)}/100
        </span>
      ),
    },
    {
      key: 'created_at',
      label: 'Timestamp',
      render: (row) => (
        <span className="whitespace-nowrap text-xs text-slate-400">
          {formatTimestamp(row.created_at)}
        </span>
      ),
    },
    {
      key: 'actions',
      label: 'Details',
      render: (row) => (
        <button
          type="button"
          onClick={() => onSelectScan?.({ scanType: row.scan_type, scanId: row.scan_id })}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-white"
        >
          <Eye className="h-3.5 w-3.5" />
          Inspect
        </button>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 rounded-2xl border border-slate-800/90 bg-slate-900/75 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-white">Live Security Telemetry</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Real-time metrics and trends aggregated from your persisted URL and email scans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Analytics timeframe"
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value={7}>Last 7 Days</option>
            <option value={14}>Last 14 Days</option>
            <option value={30}>Last 30 Days</option>
          </select>

          <button
            type="button"
            onClick={loadAnalytics}
            disabled={isLoading}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-white disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={loadAnalytics}
            className="rounded-lg border border-rose-500/40 bg-rose-500/20 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/30"
          >
            Retry
          </button>
        </div>
      )}

      {isLoading && !analytics ? (
        <div
          aria-live="polite"
          className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/90 bg-slate-900/75 p-12 text-center"
        >
          <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
          <p className="mt-3 text-sm text-slate-300">Loading security analytics...</p>
        </div>
      ) : (
        <>
          <section
            aria-label="Key security metrics"
            className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"
          >
            <StatCard
              title="Total Scans"
              value={summary.total_scans.toLocaleString()}
              subtitle={`${summary.url_scans} URL · ${summary.email_scans} Email`}
              icon={Radar}
              accent="cyan"
              badgeText={null}
            />
            <StatCard
              title="Phishing Detected"
              value={summary.phishing_detections.toLocaleString()}
              subtitle={pctShare(summary.phishing_detections, summary.total_scans)}
              icon={ShieldAlert}
              accent="rose"
              badgeText={null}
            />
            <StatCard
              title="Suspicious Detections"
              value={summary.suspicious_detections.toLocaleString()}
              subtitle={pctShare(summary.suspicious_detections, summary.total_scans)}
              icon={AlertTriangle}
              accent="amber"
              badgeText={null}
            />
            <StatCard
              title="Low-Risk Detections"
              value={summary.low_risk_detections.toLocaleString()}
              subtitle={pctShare(summary.low_risk_detections, summary.total_scans)}
              icon={ShieldCheck}
              accent="emerald"
              badgeText={null}
            />
          </section>

          {summary.total_scans === 0 && (
            <section className="flex flex-col items-start justify-between gap-4 rounded-2xl border border-dashed border-slate-700 bg-slate-900/50 p-5 sm:flex-row sm:items-center">
              <div>
                <h3 className="text-sm font-semibold text-white">No Scans Recorded Yet</h3>
                <p className="mt-1 text-xs text-slate-400">
                  Run your first static URL or plain-text email scan to populate live charts and
                  threat telemetry.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onNavigate?.('url-scanner')}
                  className="rounded-xl bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
                >
                  Scan URL
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate?.('email-scanner')}
                  className="rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40"
                >
                  Scan Email
                </button>
              </div>
            </section>
          )}

          <section className="grid gap-6 xl:grid-cols-12">
            <div className="xl:col-span-6">
              <DailyTrendsChart
                data={analytics?.daily_trends || []}
                days={analytics?.days || days}
              />
            </div>
            <div className="xl:col-span-3">
              <RiskDistributionChart data={analytics?.risk_distribution || []} />
            </div>
            <div className="xl:col-span-3">
              <VectorDistributionChart data={analytics?.vector_distribution || []} />
            </div>
          </section>

          <section>
            <DataTable
              title="Recent Activity"
              subtitle="Latest URL and email inspections recorded in your account"
              headerRight={
                <button
                  type="button"
                  onClick={() => onNavigate?.('history')}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
                >
                  View Full History
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              }
              columns={columns}
              rows={analytics?.recent_activity || []}
              keyField="history_id"
              emptyMessage="No recent scans recorded yet."
            />
          </section>
        </>
      )}
    </div>
  )
}

export default DashboardPage
