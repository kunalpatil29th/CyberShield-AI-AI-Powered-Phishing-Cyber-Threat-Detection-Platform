import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi, beforeEach } from 'vitest'
import * as scanApi from '../api/scanApi'
import EmailScannerPage from './EmailScannerPage'
import UrlScannerPage from './UrlScannerPage'

const MOCK_URL_SCAN_RESPONSE = {
  scan_id: '11111111-1111-1111-1111-111111111111',
  result_id: '22222222-2222-2222-2222-222222222222',
  url: 'http://secure-login-verify-account.example.com/auth',
  normalized_host: 'secure-login-verify-account.example.com',
  url_hash: 'abcdef1234567890abcdef1234567890',
  prediction: 'phishing',
  verdict: 'phishing',
  risk_category: 'High Risk',
  risk_score: 91,
  probability_scores: {
    legitimate: 0.09,
    phishing: 0.91,
  },
  models: {
    selected_model: 'xgboost',
    models_agree: true,
    xgboost: {
      model_name: 'xgboost',
      prediction: 'phishing',
      legitimate_probability: 0.09,
      phishing_probability: 0.91,
    },
    random_forest: {
      model_name: 'random_forest',
      prediction: 'phishing',
      legitimate_probability: 0.14,
      phishing_probability: 0.86,
    },
  },
  extracted_features: {
    url_length: 51,
    has_https: 0,
    num_hyphens: 3,
    suspicious_keyword_count: 2,
  },
  explanation: {
    scan_id: '11111111-1111-1111-1111-111111111111',
    url: 'http://secure-login-verify-account.example.com/auth',
    model_name: 'xgboost',
    predicted_label: 'phishing',
    verdict: 'phishing',
    risk_category: 'High Risk',
    risk_score: 91,
    phishing_probability: 0.91,
    legitimate_probability: 0.09,
    base_value: -0.15,
    base_probability: 0.46,
    predicted_log_odds: 2.31,
    shap_additivity_error: 0.0001,
    summary: 'Missing HTTPS and suspicious keywords increased the phishing risk estimate.',
    disclaimer:
      'SHAP feature contributions explain why the model assigned this probability and are not independent proof that a URL is malicious.',
    top_features: [
      {
        feature: 'has_https',
        label: 'HTTPS Protocol Used',
        value: 0,
        shap_value: 1.42,
        abs_shap_value: 1.42,
        direction: 'increases_risk',
        explanation: 'URL does not use HTTPS encryption.',
      },
      {
        feature: 'num_dots',
        label: 'Dot Count',
        value: 2,
        shap_value: -0.25,
        abs_shap_value: 0.25,
        direction: 'decreases_risk',
        explanation: 'Low dot count slightly lowered risk.',
      },
    ],
    positive_contributions: [
      {
        feature: 'has_https',
        label: 'HTTPS Protocol Used',
        value: 0,
        shap_value: 1.42,
        abs_shap_value: 1.42,
        direction: 'increases_risk',
        explanation: 'URL does not use HTTPS encryption.',
      },
    ],
    negative_contributions: [
      {
        feature: 'num_dots',
        label: 'Dot Count',
        value: 2,
        shap_value: -0.25,
        abs_shap_value: 0.25,
        direction: 'decreases_risk',
        explanation: 'Low dot count slightly lowered risk.',
      },
    ],
    all_contributions: [],
    static_analysis_only: true,
  },
  latency_ms: 18,
  static_analysis_only: true,
  created_at: '2026-12-25T10:00:00Z',
}

const MOCK_EMAIL_SCAN_RESPONSE = {
  scan_id: '33333333-3333-3333-3333-333333333333',
  result_id: '44444444-4444-4444-4444-444444444444',
  subject: 'URGENT: Verify password',
  sender: 'alert@example-verify.com',
  content_hash: '1234567890abcdef1234567890abcdef',
  prediction: 'phishing',
  verdict: 'phishing',
  risk_category: 'High Risk',
  risk_score: 88,
  probability_scores: {
    legitimate: 0.12,
    phishing: 0.88,
  },
  model_name: 'tfidf_logistic_regression',
  extracted_features: {
    char_count: 145,
    urgency_keyword_count: 2,
    url_count: 1,
  },
  latency_ms: 9,
  static_analysis_only: true,
  created_at: '2026-12-25T10:05:00Z',
}

describe('Live URL & Email Scanners (Day 14)', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('validates invalid URLs before calling the backend', async () => {
    const spy = vi.spyOn(scanApi, 'scanUrl')
    render(<UrlScannerPage />)

    fireEvent.change(screen.getByLabelText(/Target URL/i), {
      target: { value: 'not-a-valid-url' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Scan URL/i }))

    expect(screen.getByRole('alert')).toHaveTextContent(/http:\/\/ or https:\/\//i)
    expect(spy).not.toHaveBeenCalled()
  })

  it('shows loading state and renders URL prediction, model comparison, and SHAP explanation', async () => {
    let resolveRequest
    vi.spyOn(scanApi, 'scanUrl').mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveRequest = resolve
        })
    )

    render(<UrlScannerPage />)

    fireEvent.change(screen.getByLabelText(/Target URL/i), {
      target: { value: 'http://secure-login-verify-account.example.com/auth' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Scan URL/i }))

    expect(screen.getByRole('button', { name: /Scanning URL.../i })).toBeDisabled()

    resolveRequest(MOCK_URL_SCAN_RESPONSE)

    await waitFor(() => {
      expect(screen.getByText('High Risk')).toBeInTheDocument()
    })

    expect(screen.getAllByText('91.00%')).toHaveLength(2)
    expect(screen.getByText('Model Comparison')).toBeInTheDocument()
    expect(screen.getByText('Models Agree')).toBeInTheDocument()
    expect(screen.getByText('Explainable AI (SHAP Feature Attribution)')).toBeInTheDocument()
    expect(
      screen.getByText(/Missing HTTPS and suspicious keywords increased/i)
    ).toBeInTheDocument()
    expect(screen.getByText('Extracted Static URL Features')).toBeInTheDocument()
    expect(screen.getByText(/not independent proof/i)).toBeInTheDocument()
  })

  it('surfaces backend API errors gracefully in URL scanner', async () => {
    vi.spyOn(scanApi, 'scanUrl').mockRejectedValue({
      response: { data: { detail: 'ML artifacts unavailable' } },
    })

    render(<UrlScannerPage />)

    fireEvent.change(screen.getByLabelText(/Target URL/i), {
      target: { value: 'https://example.com' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Scan URL/i }))

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('ML artifacts unavailable')
    })
  })

  it('validates email form and renders live TF-IDF scan result', async () => {
    const spy = vi.spyOn(scanApi, 'scanEmail').mockResolvedValue(MOCK_EMAIL_SCAN_RESPONSE)
    render(<EmailScannerPage />)

    // Empty submission triggers validation error
    fireEvent.click(screen.getByRole('button', { name: /Scan Email/i }))
    expect(screen.getByRole('alert')).toHaveTextContent(/Email subject is required/i)
    expect(spy).not.toHaveBeenCalled()

    // Valid submission calls API
    fireEvent.change(screen.getByLabelText(/Email Subject/i), {
      target: { value: 'URGENT: Verify password' },
    })
    fireEvent.change(screen.getByLabelText(/Sender Address/i), {
      target: { value: 'alert@example-verify.com' },
    })
    fireEvent.change(screen.getByLabelText(/Plain-Text Email Body/i), {
      target: { value: 'Please reset your password immediately at http://example.com/reset.' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Scan Email/i }))

    await waitFor(() => {
      expect(screen.getByText('High Risk')).toBeInTheDocument()
    })

    expect(spy).toHaveBeenCalledWith({
      subject: 'URGENT: Verify password',
      sender: 'alert@example-verify.com',
      body: 'Please reset your password immediately at http://example.com/reset.',
    })
    expect(screen.getByText('88.00%')).toBeInTheDocument()
    expect(screen.getByText('Extracted Email Lexical & Structural Features')).toBeInTheDocument()
  })

  it('surfaces backend API errors gracefully in Email scanner', async () => {
    vi.spyOn(scanApi, 'scanEmail').mockRejectedValue({
      response: { data: { detail: 'Email model not loaded' } },
    })

    render(<EmailScannerPage />)

    fireEvent.change(screen.getByLabelText(/Email Subject/i), {
      target: { value: 'Test Subject' },
    })
    fireEvent.change(screen.getByLabelText(/Plain-Text Email Body/i), {
      target: { value: 'This is a sufficiently long email body for testing API failures.' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Scan Email/i }))

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Email model not loaded')
    })
  })
})
