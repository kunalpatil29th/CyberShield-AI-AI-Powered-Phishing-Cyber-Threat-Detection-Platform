import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Eye,
  Loader2,
  RotateCcw,
  Search,
  ShieldCheck,
} from 'lucide-react'
import { extractApiErrorMessage } from '../api/authApi'
import { fetchScanHistory } from '../api/scanApi'
import DataTable from '../components/common/DataTable'
import VerdictBadge from '../components/common/VerdictBadge'
import { formatTimestamp } from '../utils/formatters'

/**
 * Live user-scoped Scan History page backed by PostgreSQL / FastAPI pagination and filters.
 */
function HistoryPage({ onSelectScan }) {
  const [scanType, setScanType] = useState('all')
  const [searchInput, setSearchInput] = useState('')
  const [appliedSearch, setAppliedSearch] = useState('')
  const [riskFilter, setRiskFilter] = useState('all')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(10)

  const [historyData, setHistoryData] = useState({
    items: [],
    total: 0,
    page: 1,
    page_size: 10,
    total_pages: 1,
  })
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState('')

  const loadHistory = useCallback(async () => {
    setIsLoading(true)
    setError('')
    try {
      const data = await fetchScanHistory({
        scanType,
        search: appliedSearch,
        risk: riskFilter,
        dateFrom,
        dateTo,
        page,
        pageSize,
      })
      setHistoryData(data)
    } catch (err) {
      setError(extractApiErrorMessage(err, 'Failed to load scan history.'))
    } finally {
      setIsLoading(false)
    }
  }, [scanType, appliedSearch, riskFilter, dateFrom, dateTo, page, pageSize])

  useEffect(() => {
    loadHistory()
  }, [loadHistory])

  const handleSearchSubmit = (e) => {
    e.preventDefault()
    setPage(1)
    setAppliedSearch(searchInput.trim())
  }

  const handleResetFilters = () => {
    setScanType('all')
    setSearchInput('')
    setAppliedSearch('')
    setRiskFilter('all')
    setDateFrom('')
    setDateTo('')
    setPage(1)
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
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-white"
        >
          <Eye className="h-3.5 w-3.5" />
          View Details
        </button>
      ),
    },
  ]

  const hasActiveFilters =
    scanType !== 'all' || appliedSearch || riskFilter !== 'all' || dateFrom || dateTo

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              User-Scoped Scan Archive
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Showing only scan records belonging to your authenticated account.
            </p>
          </div>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={handleResetFilters}
              className="inline-flex items-center gap-1.5 self-start rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Filters
            </button>
          )}
        </div>

        <form onSubmit={handleSearchSubmit} className="mt-4 grid gap-3 md:grid-cols-12">
          <div className="relative md:col-span-4">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              aria-label="Search scan targets"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search URL or email subject..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2 pr-3 pl-9 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by scan type"
            value={scanType}
            onChange={(e) => {
              setScanType(e.target.value)
              setPage(1)
            }}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none md:col-span-2"
          >
            <option value="all">All Vectors</option>
            <option value="url">URL Scans</option>
            <option value="email">Email Scans</option>
          </select>

          <select
            aria-label="Filter by risk level"
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value)
              setPage(1)
            }}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none md:col-span-2"
          >
            <option value="all">All Risk Levels</option>
            <option value="high">High Risk (Phishing)</option>
            <option value="medium">Medium Risk (Suspicious)</option>
            <option value="low">Low Risk (Legitimate)</option>
          </select>

          <input
            type="date"
            aria-label="Filter from date"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value)
              setPage(1)
            }}
            className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none md:col-span-2"
          />

          <div className="flex gap-2 md:col-span-2">
            <input
              type="date"
              aria-label="Filter to date"
              value={dateTo}
              onChange={(e) => {
                setDateTo(e.target.value)
                setPage(1)
              }}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="submit"
              className="shrink-0 rounded-xl bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
            >
              Search
            </button>
          </div>
        </form>
      </section>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {isLoading ? (
        <div
          aria-live="polite"
          className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/90 bg-slate-900/75 p-10 text-center"
        >
          <Loader2 className="h-7 w-7 animate-spin text-cyan-400" />
          <p className="mt-3 text-sm text-slate-300">Loading your scan history...</p>
        </div>
      ) : (
        <DataTable
          title="Inspection Archive"
          subtitle={`Showing ${historyData.items.length} of ${historyData.total} recorded scans`}
          headerRight={
            <select
              aria-label="Rows per page"
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value))
                setPage(1)
              }}
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value={10}>10 / page</option>
              <option value={20}>20 / page</option>
              <option value={50}>50 / page</option>
            </select>
          }
          columns={columns}
          rows={historyData.items}
          keyField="history_id"
          emptyMessage="No scan records found for your account with the current filters."
        />
      )}

      {!isLoading && historyData.total > 0 && (
        <div className="flex flex-col items-center justify-between gap-3 rounded-2xl border border-slate-800/90 bg-slate-900/75 px-5 py-3.5 text-xs text-slate-300 sm:flex-row">
          <div>
            Page <span className="font-mono font-semibold text-white">{historyData.page}</span> of{' '}
            <span className="font-mono font-semibold text-white">{historyData.total_pages}</span>{' '}
            · Total <span className="font-mono text-white">{historyData.total}</span> scans
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={historyData.page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-1.5 font-medium text-slate-200 transition hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={historyData.page >= historyData.total_pages}
              onClick={() => setPage((p) => Math.min(historyData.total_pages, p + 1))}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-1.5 font-medium text-slate-200 transition hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

export default HistoryPage
