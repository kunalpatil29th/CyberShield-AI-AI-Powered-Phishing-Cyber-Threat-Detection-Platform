import { apiClient } from './client'

/**
 * Submit a URL for static phishing detection (XGBoost, Random Forest, and SHAP).
 */
export async function scanUrl({ url }) {
  const response = await apiClient.post('/api/scan/url', { url })
  return response.data
}

/**
 * Fetch a previously saved URL scan by its UUID.
 */
export async function fetchUrlScanById(scanId) {
  const response = await apiClient.get(`/api/scan/url/${encodeURIComponent(scanId)}`)
  return response.data
}

/**
 * Request a stateless SHAP explanation for a URL.
 */
export async function explainUrl({ url, topN = 8 }) {
  const response = await apiClient.post(`/api/scan/url/explain?top_n=${topN}`, { url })
  return response.data
}

/**
 * Submit plain-text email fields for static TF-IDF phishing classification.
 */
export async function scanEmail({ subject, sender, body }) {
  const payload = {
    subject,
    body,
  }
  if (sender && sender.trim()) {
    payload.sender = sender.trim()
  }
  const response = await apiClient.post('/api/scan/email', payload)
  return response.data
}

/**
 * Fetch a previously saved email scan by its UUID.
 */
export async function fetchEmailScanById(scanId) {
  const response = await apiClient.get(`/api/scan/email/${encodeURIComponent(scanId)}`)
  return response.data
}

/**
 * Fetch paginated, user-scoped scan history with optional vector, search, risk, and date filters.
 */
export async function fetchScanHistory({
  scanType = 'all',
  search = '',
  risk = 'all',
  dateFrom = '',
  dateTo = '',
  page = 1,
  pageSize = 10,
} = {}) {
  const params = {
    scan_type: scanType,
    page,
    page_size: pageSize,
  }
  if (search && search.trim()) {
    params.search = search.trim()
  }
  if (risk && risk !== 'all') {
    params.risk = risk
  }
  if (dateFrom) {
    params.date_from = dateFrom
  }
  if (dateTo) {
    params.date_to = dateTo
  }

  const response = await apiClient.get('/api/history', { params })
  return response.data
}

/**
 * Fetch authenticated user-scoped security analytics overview from PostgreSQL.
 */
export async function fetchAnalyticsOverview({ days = 14 } = {}) {
  const response = await apiClient.get('/api/analytics/overview', {
    params: { days },
  })
  return response.data
}
