import { useState } from 'react'
import {
  AlertTriangle,
  Info,
  Loader2,
  Mail,
  RotateCcw,
  Send,
  ShieldCheck,
  User,
} from 'lucide-react'
import { extractApiErrorMessage } from '../api/authApi'
import { scanEmail } from '../api/scanApi'
import ExtractedFeaturesGrid from '../components/scanners/ExtractedFeaturesGrid'
import RiskPredictionCard from '../components/scanners/RiskPredictionCard'

const SAFE_TEST_EMAILS = [
  {
    label: 'Phishing-Style Example',
    subject: 'URGENT: Verify your corporate account password immediately',
    sender: 'security-alert@example-verify.com',
    body:
      'Dear user, your mailbox credentials expire within 24 hours. Click http://example.com/verify-now to confirm your password and avoid immediate account suspension.',
  },
  {
    label: 'Benign Team Update',
    subject: 'Weekly engineering sprint sync notes',
    sender: 'engineering-lead@example.org',
    body:
      'Hi team, please find our sprint review agenda for Thursday at 10 AM. We will cover backend test coverage, model evaluation metrics, and release readiness.',
  },
]

function validateEmailForm({ subject, sender, body }) {
  const cleanSubject = subject.trim()
  const cleanSender = sender.trim()
  const cleanBody = body.trim()

  if (!cleanSubject) {
    return 'Email subject is required.'
  }
  if (cleanSubject.length > 500) {
    return 'Email subject must be 500 characters or fewer.'
  }
  if (cleanSender.length > 320) {
    return 'Sender address must be 320 characters or fewer.'
  }
  if (cleanBody.length < 10) {
    return 'Email body must be at least 10 characters long.'
  }
  if (cleanBody.length > 25000) {
    return 'Email body must be 25,000 characters or fewer.'
  }
  return ''
}

function EmailScannerPage() {
  const [subject, setSubject] = useState('')
  const [sender, setSender] = useState('')
  const [body, setBody] = useState('')
  const [validationError, setValidationError] = useState('')
  const [apiError, setApiError] = useState('')
  const [isScanning, setIsScanning] = useState(false)
  const [scanResult, setScanResult] = useState(null)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setApiError('')

    const err = validateEmailForm({ subject, sender, body })
    if (err) {
      setValidationError(err)
      return
    }
    setValidationError('')
    setIsScanning(true)

    try {
      const response = await scanEmail({
        subject: subject.trim(),
        sender: sender.trim() || undefined,
        body: body.trim(),
      })
      setScanResult(response)
    } catch (error) {
      setApiError(
        extractApiErrorMessage(error, 'Failed to analyze email. Please verify backend connectivity.')
      )
    } finally {
      setIsScanning(false)
    }
  }

  const handleReset = () => {
    setSubject('')
    setSender('')
    setBody('')
    setValidationError('')
    setApiError('')
    setScanResult(null)
  }

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800/90 bg-slate-900/75 p-5 sm:p-6">
        <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
          <ShieldCheck className="h-3.5 w-3.5" />
          Plain-Text TF-IDF Inspection · No Attachment Execution
        </div>
        <h2 className="mt-3 text-xl font-semibold text-white">
          Static Email Content Inspector
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Classify plain-text email subject lines and message bodies with the trained TF-IDF +
          Logistic Regression pipeline without rendering HTML or opening links/attachments.
        </p>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label htmlFor="email-subject-input" className="block text-xs font-medium text-slate-300">
                Email Subject
              </label>
              <div className="relative mt-1.5">
                <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <input
                  id="email-subject-input"
                  type="text"
                  value={subject}
                  onChange={(e) => {
                    setSubject(e.target.value)
                    if (validationError) setValidationError('')
                  }}
                  placeholder="Enter email subject line"
                  className="w-full rounded-xl border border-slate-800 bg-slate-950/90 py-2.5 pl-10 pr-4 text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                />
              </div>
            </div>

            <div>
              <label htmlFor="email-sender-input" className="block text-xs font-medium text-slate-300">
                Sender Address <span className="text-slate-500">(optional)</span>
              </label>
              <div className="relative mt-1.5">
                <User className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <input
                  id="email-sender-input"
                  type="text"
                  value={sender}
                  onChange={(e) => {
                    setSender(e.target.value)
                    if (validationError) setValidationError('')
                  }}
                  placeholder="sender@example.com"
                  className="w-full rounded-xl border border-slate-800 bg-slate-950/90 py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                />
              </div>
            </div>
          </div>

          <div>
            <label htmlFor="email-body-input" className="block text-xs font-medium text-slate-300">
              Plain-Text Email Body
            </label>
            <textarea
              id="email-body-input"
              rows={6}
              value={body}
              onChange={(e) => {
                setBody(e.target.value)
                if (validationError) setValidationError('')
              }}
              placeholder="Paste the plain-text email message body here (minimum 10 characters)..."
              className="mt-1.5 w-full rounded-xl border border-slate-800 bg-slate-950/90 p-3.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            />
          </div>

          {validationError && (
            <p role="alert" className="text-xs font-medium text-rose-400">
              {validationError}
            </p>
          )}

          <div className="flex flex-col gap-3 pt-1 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-500">Test examples:</span>
              {SAFE_TEST_EMAILS.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  disabled={isScanning}
                  onClick={() => {
                    setSubject(sample.subject)
                    setSender(sample.sender)
                    setBody(sample.body)
                    setValidationError('')
                    setApiError('')
                  }}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1 text-xs text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-50"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              {(subject || sender || body || scanResult) && (
                <button
                  type="button"
                  onClick={handleReset}
                  disabled={isScanning}
                  className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Clear
                </button>
              )}

              <button
                type="submit"
                disabled={isScanning}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-60 sm:flex-none"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Analyzing Email...
                  </>
                ) : (
                  <>
                    <Send className="h-4 w-4" />
                    Scan Email
                  </>
                )}
              </button>
            </div>
          </div>
        </form>

        {apiError && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <div>
              <p className="font-medium text-rose-300">Email Scan Error</p>
              <p className="mt-0.5 text-xs text-rose-200/90">{apiError}</p>
            </div>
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
            Running TF-IDF vectorization and static email classification...
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Content is evaluated purely as plain text; embedded links are never followed.
          </p>
        </section>
      )}

      {!isScanning && scanResult && (
        <div className="space-y-6">
          <div className="flex flex-col gap-2 rounded-xl border border-slate-800 bg-slate-950/70 px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <span className="text-slate-400">Subject: </span>
              <span className="font-medium text-slate-100">{scanResult.subject}</span>
              {scanResult.sender && (
                <span className="ml-3 font-mono text-slate-400">({scanResult.sender})</span>
              )}
            </div>
            <div className="text-slate-400">
              Content SHA-256:{' '}
              <span className="font-mono text-slate-300">
                {scanResult.content_hash?.slice(0, 12)}…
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
            modelLabel={scanResult.model_name}
          />

          <div className="flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-900/75 p-4 text-xs leading-relaxed text-slate-300">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
            <div>
              <p className="font-medium text-slate-200">NLP Model &amp; Scope Notice</p>
              <p className="mt-1 text-slate-400">
                Email predictions use the trained TF-IDF + Logistic Regression model on plain-text
                content only. Attachments and external links are never opened, and SHAP feature
                explanations are currently scoped to URL inspections.
              </p>
            </div>
          </div>

          <ExtractedFeaturesGrid
            title="Extracted Email Lexical & Structural Features"
            features={scanResult.extracted_features}
          />
        </div>
      )}
    </div>
  )
}

export default EmailScannerPage
