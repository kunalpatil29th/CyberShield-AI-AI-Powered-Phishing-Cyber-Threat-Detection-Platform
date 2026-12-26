import { useEffect, useState } from 'react'
import { AlertCircle, CheckCircle2, RefreshCw, Server, Shield, Sliders, User } from 'lucide-react'
import { extractApiErrorMessage } from '../api/authApi'
import { useAuth } from '../context/AuthContext'

/**
 * Settings page featuring live authenticated user profile updates and backend telemetry.
 */
function SettingsPage({ health, healthLoading, healthError, onRefreshHealth }) {
  const { user, updateProfile } = useAuth()
  const [fullName, setFullName] = useState(user?.full_name || '')
  const [strictStaticMode, setStrictStaticMode] = useState(true)
  const [suspiciousThreshold, setSuspiciousThreshold] = useState(40)
  const [saving, setSaving] = useState(false)
  const [savedNotice, setSavedNotice] = useState('')
  const [saveError, setSaveError] = useState('')

  useEffect(() => {
    if (user?.full_name) {
      setFullName(user.full_name)
    }
  }, [user?.full_name])

  const handleSaveProfile = async (event) => {
    event.preventDefault()
    const trimmed = fullName.trim()
    if (trimmed.length < 2) {
      setSaveError('Display name must contain at least 2 characters.')
      setSavedNotice('')
      return
    }

    setSaveError('')
    setSavedNotice('')
    setSaving(true)
    try {
      await updateProfile({ fullName: trimmed })
      setSavedNotice('Profile updated in backend database.')
    } catch (err) {
      setSaveError(extractApiErrorMessage(err, 'Failed to update profile.'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-2">
        <form
          onSubmit={handleSaveProfile}
          className="space-y-5 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-6"
        >
          <div className="flex items-center gap-2 text-cyan-400">
            <User className="h-4 w-4" />
            <h2 className="text-base font-semibold text-white">
              Authenticated Analyst Profile
            </h2>
          </div>

          <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 text-xs sm:grid-cols-2">
            <div>
              <div className="text-slate-400">Account Email</div>
              <div className="mt-0.5 truncate font-mono text-slate-200">{user?.email}</div>
            </div>
            <div>
              <div className="text-slate-400">Access Role</div>
              <div className="mt-0.5 font-mono uppercase text-cyan-300">{user?.role}</div>
            </div>
          </div>

          <div>
            <label htmlFor="analyst-name" className="block text-xs font-medium text-slate-300">
              Full Name
            </label>
            <input
              id="analyst-name"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-1.5 font-medium text-slate-300">
                <Sliders className="h-3.5 w-3.5 text-amber-400" />
                Suspicious Risk Threshold (UI Preview)
              </span>
              <span className="font-mono text-cyan-300">{suspiciousThreshold}%</span>
            </div>
            <input
              type="range"
              min={25}
              max={65}
              value={suspiciousThreshold}
              onChange={(e) => setSuspiciousThreshold(Number(e.target.value))}
              className="mt-2 w-full accent-cyan-400"
            />
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5">
            <input
              type="checkbox"
              checked={strictStaticMode}
              onChange={(e) => setStrictStaticMode(e.target.checked)}
              className="mt-0.5 accent-cyan-400"
            />
            <div className="text-xs">
              <div className="font-medium text-slate-200">
                Enforce Static-Only Inspection Guard
              </div>
              <div className="mt-0.5 text-slate-400">
                Always prohibit fetching submitted URLs or opening attachments.
              </div>
            </div>
          </label>

          {saveError && (
            <div className="flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{saveError}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={saving}
              className="rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
            >
              {saving ? 'Saving...' : 'Save Profile'}
            </button>
            {savedNotice && (
              <span className="inline-flex items-center gap-1 text-xs text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {savedNotice}
              </span>
            )}
          </div>
        </form>

        <section className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-900/75 p-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-emerald-400">
              <Server className="h-4 w-4" />
              <h2 className="text-base font-semibold text-white">
                Backend Connectivity &amp; Safety
              </h2>
            </div>
            <button
              type="button"
              onClick={onRefreshHealth}
              disabled={healthLoading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/40 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
              Test Health
            </button>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3">
              <span className="text-slate-400">API Base URL</span>
              <span className="font-mono text-slate-200">
                {import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000'}
              </span>
            </div>

            <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3">
              <span className="text-slate-400">Live Health Status</span>
              <span className={health ? 'font-medium text-emerald-400' : 'font-medium text-rose-400'}>
                {health ? `Online (${health.latencyMs} ms) — v${health.version}` : healthError || 'Offline'}
              </span>
            </div>

            <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-3">
              <span className="text-slate-400">ML Models Ready</span>
              <span className="font-mono text-slate-200">
                {health ? String(health.ml_models_ready) : 'unknown'}
              </span>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 text-xs text-slate-400">
            <div className="flex items-center gap-1.5 font-medium text-slate-200">
              <Shield className="h-3.5 w-3.5 text-cyan-400" />
              JWT + bcrypt Session Security
            </div>
            <p className="mt-1">
              Passwords are salted and hashed with <code className="text-cyan-300">bcrypt</code>; API requests authenticate via signed Bearer JWT tokens.
            </p>
          </div>
        </section>
      </div>
    </div>
  )
}

export default SettingsPage
