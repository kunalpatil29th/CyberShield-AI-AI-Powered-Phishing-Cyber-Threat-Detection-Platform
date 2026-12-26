import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import {
  fetchCurrentUser,
  loginUser,
  registerUser,
  updateCurrentUserProfile,
} from '../api/authApi'
import { setUnauthorizedHandler, TOKEN_STORAGE_KEY } from '../api/client'

const AuthContext = createContext(null)

/**
 * Provides JWT authentication state, session restoration, login/register, and logout.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [token, setToken] = useState(() => window.localStorage.getItem(TOKEN_STORAGE_KEY))
  const [initializing, setInitializing] = useState(Boolean(window.localStorage.getItem(TOKEN_STORAGE_KEY)))

  const logout = useCallback(() => {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY)
    setToken(null)
    setUser(null)
    setInitializing(false)
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(logout)
    return () => setUnauthorizedHandler(null)
  }, [logout])

  useEffect(() => {
    let cancelled = false
    const storedToken = window.localStorage.getItem(TOKEN_STORAGE_KEY)

    async function verifySession() {
      if (!storedToken) {
        setInitializing(false)
        return
      }
      try {
        const profile = await fetchCurrentUser()
        if (!cancelled) {
          setUser(profile)
        }
      } catch {
        if (!cancelled) {
          window.localStorage.removeItem(TOKEN_STORAGE_KEY)
          setToken(null)
          setUser(null)
        }
      } finally {
        if (!cancelled) {
          setInitializing(false)
        }
      }
    }

    verifySession()
    return () => {
      cancelled = true
    }
  }, [])

  const login = useCallback(async ({ email, password }) => {
    const data = await loginUser({ email, password })
    window.localStorage.setItem(TOKEN_STORAGE_KEY, data.access_token)
    setToken(data.access_token)
    setUser(data.user)
    return data
  }, [])

  const register = useCallback(async ({ fullName, email, password }) => {
    const registered = await registerUser({ fullName, email, password })
    const loggedIn = await loginUser({ email, password })
    window.localStorage.setItem(TOKEN_STORAGE_KEY, loggedIn.access_token)
    setToken(loggedIn.access_token)
    setUser(loggedIn.user)
    return registered
  }, [])

  const updateProfile = useCallback(async ({ fullName }) => {
    const updated = await updateCurrentUserProfile({ fullName })
    setUser(updated)
    return updated
  }, [])

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: Boolean(user && token),
        initializing,
        login,
        register,
        logout,
        updateProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider')
  }
  return ctx
}
