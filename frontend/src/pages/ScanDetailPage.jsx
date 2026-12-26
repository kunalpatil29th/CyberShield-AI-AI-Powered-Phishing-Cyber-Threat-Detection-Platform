import { useEffect, useState } from 'react'
import { AlertTriangle, ArrowLeft, Globe, Info, Loader2, Mail, ShieldCheck } from 'lucide-react'
import { extractApiErrorMessage } from '../api/authApi'
import { fetchEmailScanById, fetchUrlScanById } from '../api/scanApi'
import ExtractedFeaturesGrid from '../components/scanners/ExtractedFeaturesGrid'
import ModelComparisonPanel from '../components/scanners/ModelComparisonPanel'
import RiskPredictionCard from '../components/scanners/RiskPredictionCard'
import ShapExplanationPanel from '../components/scanners/ShapExplanationPanel'
import { formatTimestamp } from '../utils/formatters'

/**
 * Full persisted scan detail view for a user-owned URL or Email scan.
 */
function ScanDetailPage({ scanType, scanId, onBack }) {
  const [detail, setDetail] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    async function loadDetail() {
      setIsLoading(true)
      setError('')
      try {
        const data =
          scanType === 'email'
            ? await fetchEmailScanById(scanId)
            : await fetchUrlScanById(scanId)
        if (active) {
          setDetail(data)
        }
      } catch (err) {
        if (active) {
          setError(extractApiErrorMessage(err, 'Unable to load scan details.'))
        }
      } finally {
        if (active) {
          setIsLoading(false)
        }
      }
    }

    if (scanId) {
      loadDetail()
    }
    return () => {
      active = false
    }
  }, [scanId, scanType])

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Scan History
        </button>

        <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
          <ShieldCheck className="h-3.5 w-3.5" />
          {scanType === 'email' ? 'Persisted Email Scan Record' : 'Persisted URL Scan Record'}
        </div>
      </div>

      {isLoading && (
        <section
          aria-live="polite"
          className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/90 bg-slate-900/75 p-10 text-center"
        >
          <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
          <p className="mt-3 text-sm font-medium text-white">Loading saved scan details...</p>
        </section>
      )}

      {!isLoading && error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-2xl border border-rose-500/30 bg-rose-500/10 p-5 text-sm text-rose-200"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold text-rose-300">Unable to Open Scan Record</p>
            <p className="mt-1 text-xs text-rose-200/90">{error}</p>
          </div>
        </div>
      )}

      {!isLoading && !error && detail && (
        <div className="space-y-6">
          <section className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div className="min-w-0 space-y-1.5">
                <div className="flex items-center gap-2 text-xs font-medium text-cyan-300">
                  {scanType === 'email' ? (
                    <Mail className="h-4 w-4" />
                  ) : (
                    <Globe className="h-4 w-4" />
                  )}
                  <span>{scanType === 'email' ? 'Email Subject' : 'Inspected URL (Static)'}</span>
                </div>
                <code className="block break-all font-mono text-sm text-slate-100">
                  {scanType === 'email' ? detail.subject : detail.url}
                </code>
                {scanType === 'email' && detail.sender && (
                  <p className="text-xs text-slate-400">
                    Sender: <span className="font-mono text-slate-200">{detail.sender}</span>
                  </p>
                )}
                {scanType === 'url' && detail.normalized_host && (
                  <p className="text-xs text-slate-400">
                    Normalized Host:{' '}
                    <span className="font-mono text-slate-200">{detail.normalized_host}</span>
                  </p>
                )}
              </div>

              <div className="shrink-0 space-y-1 text-left text-xs text-slate-400 sm:text-right">
                <div>Recorded: {formatTimestamp(detail.created_at)}</div>
                <div className="font-mono text-slate-300">
                  SHA-256:{' '}
                  {(scanType === 'email' ? detail.content_hash : detail.url_hash)?.slice(0, 14)}…
                </div>
              </div>
            </div>
          </section>

          <RiskPredictionCard
            verdict={detail.verdict}
            riskCategory={detail.risk_category}
            riskScore={detail.risk_score}
            prediction={detail.prediction}
            probabilityScores={detail.probability_scores}
            scanId={detail.scan_id}
            latencyMs={detail.latency_ms}
            modelLabel={
              scanType === 'email' ? detail.model_name : detail.models?.selected_model
            }
          />

          {scanType === 'url' && (
            <>
              <ModelComparisonPanel models={detail.models} />
              <ShapExplanationPanel explanation={detail.explanation} />
            </>
          )}

          {scanType === 'email' && (
            <div className="flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-900/75 p-4 text-xs leading-relaxed text-slate-300">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
              <div>
                <p className="font-medium text-slate-200">Plain-Text Email Scan Scope</p>
                <p className="mt-1 text-slate-400">
                  Classified with TF-IDF + Logistic Regression without rendering HTML or executing
                  embedded links/attachments.
                </p>
              </div>
            </div>
          )}

          <ExtractedFeaturesGrid
            title={
              scanType === 'email'
                ? 'Extracted Email Lexical & Structural Features'
                : 'Extracted Static URL Features'
            }
            features={detail.extracted_features}
          />
        </div>
      )}
    </div>
  )
}

export default ScanDetailPage
