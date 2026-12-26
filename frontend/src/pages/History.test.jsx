import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as scanApi from '../api/scanApi'
import HistoryPage from './HistoryPage'
import ScanDetailPage from './ScanDetailPage'

const MOCK_HISTORY_PAGE_1 = {
  items: [
    {
      history_id: 'hist-1',
      scan_result_id: 'res-1',
      scan_id: 'url-scan-1',
      scan_type: 'url',
      target_preview: 'http://secure-login-verify-account.example.com/auth',
      verdict: 'phishing',
      risk_category: 'High Risk',
      risk_score: 94.5,
      models_agree: true,
      latency_ms: 16,
      created_at: '2026-12-26T10:00:00Z',
    },
    {
      history_id: 'hist-2',
      scan_result_id: 'res-2',
      scan_id: 'email-scan-1',
      scan_type: 'email',
      target_preview: 'Weekly engineering sprint sync',
      verdict: 'legitimate',
      risk_category: 'Low Risk',
      risk_score: 8.2,
      models_agree: null,
      latency_ms: 7,
      created_at: '2026-12-26T09:00:00Z',
    },
  ],
  total: 3,
  page: 1,
  page_size: 2,
  total_pages: 2,
}

const MOCK_URL_DETAIL = {
  scan_id: 'url-scan-1',
  result_id: 'res-1',
  url: 'http://secure-login-verify-account.example.com/auth',
  normalized_host: 'secure-login-verify-account.example.com',
  url_hash: 'abcdef1234567890abcdef1234567890',
  prediction: 'phishing',
  verdict: 'phishing',
  risk_category: 'High Risk',
  risk_score: 94.5,
  probability_scores: { legitimate: 0.055, phishing: 0.945 },
  models: {
    selected_model: 'xgboost',
    models_agree: true,
    xgboost: {
      model_name: 'xgboost',
      prediction: 'phishing',
      legitimate_probability: 0.055,
      phishing_probability: 0.945,
    },
    random_forest: {
      model_name: 'random_forest',
      prediction: 'phishing',
      legitimate_probability: 0.11,
      phishing_probability: 0.89,
    },
  },
  extracted_features: { url_length: 51, has_https: 0 },
  explanation: {
    scan_id: 'url-scan-1',
    url: 'http://secure-login-verify-account.example.com/auth',
    model_name: 'xgboost',
    predicted_label: 'phishing',
    verdict: 'phishing',
    risk_category: 'High Risk',
    risk_score: 94.5,
    phishing_probability: 0.945,
    legitimate_probability: 0.055,
    base_value: -0.1,
    base_probability: 0.47,
    predicted_log_odds: 2.8,
    shap_additivity_error: 0.0001,
    summary: 'Missing HTTPS increased phishing risk.',
    disclaimer:
      'SHAP feature contributions explain why the model assigned this probability and are not independent proof that a URL is malicious.',
    top_features: [
      {
        feature: 'has_https',
        label: 'HTTPS Protocol Used',
        value: 0,
        shap_value: 1.5,
        abs_shap_value: 1.5,
        direction: 'increases_risk',
        explanation: 'URL does not use HTTPS encryption.',
      },
    ],
    positive_contributions: [
      {
        feature: 'has_https',
        label: 'HTTPS Protocol Used',
        value: 0,
        shap_value: 1.5,
        abs_shap_value: 1.5,
        direction: 'increases_risk',
        explanation: 'URL does not use HTTPS encryption.',
      },
    ],
    negative_contributions: [],
    all_contributions: [],
    static_analysis_only: true,
  },
  latency_ms: 16,
  static_analysis_only: true,
  created_at: '2026-12-26T10:00:00Z',
}

describe('Scan History & Detail View (Day 15)', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('loads user scan history, supports search/risk/date/vector filters and pagination', async () => {
    const spy = vi.spyOn(scanApi, 'fetchScanHistory').mockResolvedValue(MOCK_HISTORY_PAGE_1)
    const onSelectScan = vi.fn()

    render(<HistoryPage onSelectScan={onSelectScan} />)

    await waitFor(() => {
      expect(screen.getByText('Inspection Archive')).toBeInTheDocument()
      expect(
        screen.getByText('http://secure-login-verify-account.example.com/auth')
      ).toBeInTheDocument()
    })

    expect(screen.getByText('Weekly engineering sprint sync')).toBeInTheDocument()

    // Filter by vector
    fireEvent.change(screen.getByLabelText(/Filter by scan type/i), {
      target: { value: 'url' },
    })
    await waitFor(() => {
      expect(spy).toHaveBeenLastCalledWith(
        expect.objectContaining({ scanType: 'url', page: 1 })
      )
    })

    // Filter by risk
    fireEvent.change(screen.getByLabelText(/Filter by risk level/i), {
      target: { value: 'high' },
    })
    await waitFor(() => {
      expect(spy).toHaveBeenLastCalledWith(
        expect.objectContaining({ risk: 'high', page: 1 })
      )
    })

    // Filter by dates
    fireEvent.change(screen.getByLabelText(/Filter from date/i), {
      target: { value: '2026-12-01' },
    })
    fireEvent.change(screen.getByLabelText(/Filter to date/i), {
      target: { value: '2026-12-26' },
    })
    await waitFor(() => {
      expect(spy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          dateFrom: '2026-12-01',
          dateTo: '2026-12-26',
          page: 1,
        })
      )
    })

    // Search submit
    fireEvent.change(screen.getByLabelText(/Search scan targets/i), {
      target: { value: 'verify-account' },
    })
    fireEvent.click(screen.getByRole('button', { name: /^Search$/i }))
    await waitFor(() => {
      expect(spy).toHaveBeenLastCalledWith(
        expect.objectContaining({ search: 'verify-account', page: 1 })
      )
    })

    // Pagination Next
    fireEvent.click(screen.getByRole('button', { name: /Next/i }))
    await waitFor(() => {
      expect(spy).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2 }))
    })

    // Open detail view callback
    const viewButtons = screen.getAllByRole('button', { name: /View Details/i })
    fireEvent.click(viewButtons[0])
    expect(onSelectScan).toHaveBeenCalledWith({ scanType: 'url', scanId: 'url-scan-1' })
  })

  it('renders ScanDetailPage for a persisted URL scan and handles Back navigation', async () => {
    vi.spyOn(scanApi, 'fetchUrlScanById').mockResolvedValue(MOCK_URL_DETAIL)
    const onBack = vi.fn()

    render(<ScanDetailPage scanType="url" scanId="url-scan-1" onBack={onBack} />)

    await waitFor(() => {
      expect(screen.getByText('High Risk')).toBeInTheDocument()
    })

    expect(
      screen.getByText('http://secure-login-verify-account.example.com/auth')
    ).toBeInTheDocument()
    expect(screen.getByText('Model Comparison')).toBeInTheDocument()
    expect(screen.getByText('Explainable AI (SHAP Feature Attribution)')).toBeInTheDocument()
    expect(screen.getByText('Extracted Static URL Features')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Back to Scan History/i }))
    expect(onBack).toHaveBeenCalledTimes(1)
  })

  it('surfaces API authorization errors on ScanDetailPage', async () => {
    vi.spyOn(scanApi, 'fetchEmailScanById').mockRejectedValue({
      response: { data: { detail: 'You do not have permission to access this scan.' } },
    })

    render(<ScanDetailPage scanType="email" scanId="foreign-id" onBack={vi.fn()} />)

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'You do not have permission to access this scan.'
      )
    })
  })
})
