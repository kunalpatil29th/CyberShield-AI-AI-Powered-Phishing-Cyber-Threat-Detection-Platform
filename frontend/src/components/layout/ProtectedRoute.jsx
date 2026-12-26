import { useEffect, useState } from 'react'
import { ShieldCheck } from 'lucide-react'
import { useAuth } from '../../context/AuthContext'
import LoginPage from '../../pages/LoginPage'
import RegisterPage from '../../pages/RegisterPage'

/**
 * Protects authenticated routes and presents Login or Registration views when signed out.
 */
function ProtectedRoute({ children }) {
  const { isAuthenticated, initializing } = useAuth()
  const [authView, setAuthView] = useState('login')

  useEffect(() => {
    if (isAuthenticated) {
      setAuthView('login')
    }
  }, [isAuthenticated])

  if (initializing) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-300">
        <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-cyan-500/15 text-cyan-400 ring-1 ring-cyan-500/30">
          <ShieldCheck className="h-6 w-6 animate-pulse" />
        </div>
        <p className="text-sm text-slate-400">Verifying security session...</p>
      </div>
    )
  }

  if (!isAuthenticated) {
    return authView === 'register' ? (
      <RegisterPage onSwitchToLogin={() => setAuthView('login')} />
    ) : (
      <LoginPage onSwitchToRegister={() => setAuthView('register')} />
    )
  }

  return children
}

export default ProtectedRoute
