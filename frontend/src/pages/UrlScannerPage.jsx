import { useState } from 'react'
import {
  AlertTriangle,
  Globe,
  Link2,
  Loader2,
  RotateCcw,
  Search,
  ShieldCheck,
} from 'lucide-react'
import { extractApiErrorMessage } from '../api/authApi'
import { explainUrl, scanUrl } from '../api/scanApi'
import ExtractedFeaturesGrid from '../components/scanners/ExtractedFeaturesGrid'
import ModelComparisonPanel from '../components/scanners/ModelComparisonPanel'
import RiskPredictionCard from '../components/scanners/RiskPredictionCard'
import ShapExplanationPanel from '../components/scanners/ShapExplanationPanel'

const SAFE_TEST_URLS = [
  {
    label: 'Phishing-Style Example',
    url: 'http://secure-login-verify-account.example.com/auth/update?session=94821',
  },
  {
    label: 'Legitimate Docs Example',
    url: 'https://docs.python.org/3/library/urllib.parse.html',
  },
  {
    label: 'IP + Shortener Example',
    url: 'http://192.0.2.10/login?next=http://bit.ly/demo-check',
  },
]

function validateUrlInput(rawUrl) {
  const trimmed = rawUrl.trim()
  if (!trimmed) {
    return 'Please enter a URL to inspect.'
  }
  if (trimmed.length > 2048) {
    return 'URL must be 2048 characters or fewer.'
  }
  if (/\s/.test(trimmed)) {
    return 'URL cannot contain spaces or line breaks.'
  }
  if (!/^https?:\/\/.+/i.test(trimmed)) {
    return 'URL must start with http:// or https://.'
  }
  try {
    const parsed = new URL(trimmed)
    if (!parsed.hostname) {
      return 'URL must include a valid hostname.'
    }
  } catch {
    return 'Please enter a valid http:// or https:// URL.'
  }
  return ''
}

function UrlScannerPage() {
  const [urlInput, setUrlInput] = useState('')
  const [validationError, setValidationError] = useState('')
  const [apiError, setApiError] = useState('')
  const [explanationWarning, setExplanationWarning] = useState('')
  const [isScanning, setIsScanning] = useState(false)
  const [scanResult, setScanResult] = useState(null)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setApiError('')
    setExplanationWarning('')

    const err = validateUrlInput(urlInput)
    if (err) {
      setValidationError(err)
      return
    }
    setValidationError('')

    const targetUrl = urlInput.trim()
    setIsScanning(true)

    try {
      const response = await scanUrl({ url: targetUrl })
      let enrichedResult = response

      if (!response?.explanation) {
        try {
          const explanation = await explainUrl({ url: targetUrl, topN: 8 })
          enrichedResult = { ...response, explanation }
        } catch {
          setExplanationWarning(
            'Prediction succeeded, but the SHAP explanation endpoint could not be loaded.'
          )
        }
      }

      setScanResult(enrichedResult)
    } catch (error) {
      setApiError(
        extractApiErrorMessage(error, 'Failed to analyze URL. Please verify backend connectivity.')
      )
    } finally {
      setIsScanning(false)
    }
  }

  const handleReset = () => {
    setUrlInput('')
    setValidationError('')
    setApiError('')
    setExplanationWarning('')
    setScanResult(null)
  }

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 sm:p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              Static ML Inspection · Zero URL Execution
            </div>
            <h2 className="mt-3 text-xl font-semibold text-white">
              Static URL Threat Inspector
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Analyze URL structure with XGBoost, Random Forest, and SHAP feature attributions
              without ever fetching, rendering, or visiting the submitted link.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
          <div>
            <label htmlFor="url-scanner-input" className="block text-xs font-medium text-slate-300">
              Target URL (http:// or https://)
            </label>
            <div className="mt-1.5 flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Link2 className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <input
                  id="url-scanner-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value)
                    if (validationError) setValidationError('')
                  }}
                  placeholder="https://example.com/login"
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full rounded-xl border border-slate-800 bg-slate-950/90 py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                />
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="submit"
                  disabled={isScanning}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-60 sm:flex-none"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Scanning URL...
                    </>
                  ) : (
                    <>
                      <Search className="h-4 w-4" />
                      Scan URL
                    </>
                  )}
                </button>

                {(urlInput || scanResult) && (
                  <button
                    type="button"
                    onClick={handleReset}
                    disabled={isScanning}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white disabled:opacity-50"
                    title="Clear scanner"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Clear
                  </button>
                )}
              </div>
            </div>

            {validationError && (
              <p role="alert" className="mt-2 text-xs font-medium text-rose-400">
                {validationError}
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-xs text-slate-500">Test examples:</span>
            {SAFE_TEST_URLS.map((sample) => (
              <button
                key={sample.label}
                type="button"
                disabled={isScanning}
                onClick={() => {
                  setUrlInput(sample.url)
                  setValidationError('')
                  setApiError('')
                }}
                className="rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1 text-xs text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-50"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </form>

        {apiError && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <div>
              <p className="font-medium text-rose-300">URL Scan Error</p>
              <p className="mt-0.5 text-xs text-rose-200/90">{apiError}</p>
            </div>
          </div>
        )}

        {explanationWarning && (
          <div className="mt-4 flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <span>{explanationWarning}</span>
          </div>
        )}
      </section>

      {isScanning && (
        <section
          aria-live="polite"
          className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/90 bg-slate-900/60 p-10 text-center"
        >
          <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
          <p className="mt-3 text-sm font-medium text-white">
            Running static feature extraction, ML scoring, and SHAP attribution...
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Submitted URLs are never fetched or opened during analysis.
          </p>
        </section>
      )}

      {!isScanning && scanResult && (
        <div className="space-y-6">
          <div className="flex flex-col gap-2 rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between">
            <div className="flex min-w-0 items-center gap-2">
              <Globe className="h-4 w-4 shrink-0 text-cyan-400" />
              <span className="shrink-0 text-slate-400">Analyzed Target:</span>
              <code className="truncate font-mono text-slate-200" title={scanResult.url}>
                {scanResult.url}
              </code>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-slate-400">
              <span>
                Host:{' '}
                <span className="font-mono text-slate-200">
                  {scanResult.normalized_host || 'N/A'}
                </span>
              </span>
              <span>
                SHA-256:{' '}
                <span className="font-mono text-slate-300">
                  {scanResult.url_hash?.slice(0, 12)}…
                </span>
              </span>
            </div>
          </div>

          <RiskPredictionCard
            verdict={scanResult.verdict}
            riskCategory={scanResult.risk_category}
            riskScore={scanResult.risk_score}
            prediction={scanResult.prediction}
            probabilityScores={scanResult.probability_scores}
            scanId={scanResult.scan_id}
            latencyMs={scanResult.latency_ms}
            modelLabel={scanResult.models?.selected_model}
          />

          <ModelComparisonPanel models={scanResult.models} />

          <ShapExplanationPanel explanation={scanResult.explanation} />

          <ExtractedFeaturesGrid
            title="Extracted Static URL Features"
            features={scanResult.extracted_features}
          />
        </div>
      )}
    </div>
  )
}

export default UrlScannerPage
