import { apiClient } from './client'

/**
 * Register a new CyberShield AI user account.
 */
export async function registerUser({ fullName, email, password }) {
  const response = await apiClient.post('/api/v1/auth/register', {
    full_name: fullName,
    email,
    password,
  })
  return response.data
}

/**
 * Authenticate an existing user and receive a JWT access token.
 */
export async function loginUser({ email, password }) {
  const response = await apiClient.post('/api/v1/auth/login', {
    email,
    password,
  })
  return response.data
}

/**
 * Fetch the currently authenticated user's profile using the stored JWT.
 */
export async function fetchCurrentUser() {
  const response = await apiClient.get('/api/v1/auth/me')
  return response.data
}

/**
 * Update the authenticated user's display name.
 */
export async function updateCurrentUserProfile({ fullName }) {
  const response = await apiClient.patch('/api/v1/users/me', {
    full_name: fullName,
  })
  return response.data
}

/**
 * Extract a readable message from FastAPI/Pydantic error responses.
 */
export function extractApiErrorMessage(err, fallback = 'Request failed. Please try again.') {
  const detail = err?.response?.data?.detail
  if (typeof detail === 'string' && detail.trim()) {
    return detail
  }
  if (Array.isArray(detail) && detail.length > 0) {
    return detail.map((item) => item?.msg || 'Validation error').join(' ')
  }
  return err?.message || fallback
}
