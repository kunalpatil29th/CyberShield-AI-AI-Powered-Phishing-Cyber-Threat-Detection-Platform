import axios from 'axios'

const rawApiBaseUrl = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '')
const API_BASE_URL = rawApiBaseUrl || (import.meta.env.PROD ? '' : 'http://127.0.0.1:8000')
export const TOKEN_STORAGE_KEY = 'cybershield_access_token'

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 20000,
  headers: {
    'Content-Type': 'application/json',
  },
})

apiClient.interceptors.request.use((config) => {
  const token = window.localStorage.getItem(TOKEN_STORAGE_KEY)
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

let unauthorizedHandler = null

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler
}

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status
    const requestUrl = error?.config?.url || ''
    const isAuthAttempt =
      requestUrl.includes('/auth/login') || requestUrl.includes('/auth/register')

    if (status === 401 && !isAuthAttempt && unauthorizedHandler) {
      unauthorizedHandler()
    }
    return Promise.reject(error)
  },
)

/**
 * Query backend health endpoint and return payload alongside measured round-trip latency.
 */
export async function fetchHealthStatus() {
  const startedAt = performance.now()
  const response = await apiClient.get('/api/v1/health')
  const latencyMs = Math.max(1, Math.round(performance.now() - startedAt))
  return {
    ...response.data,
    latencyMs,
  }
}
