import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as scanApi from '../api/scanApi'
import DashboardPage from './DashboardPage'

const MOCK_ANALYTICS = {
  days: 14,
  summary: {
    total_scans: 12,
    phishing_detections: 5,
    suspicious_detections: 3,
    low_risk_detections: 4,
    url_scans: 8,
    email_scans: 4,
  },
  daily_trends: [
    {
      date: '2026-12-25',
      label: 'Dec 25',
      url_scans: 5,
      email_scans: 2,
      total_scans: 7,
      phishing_detections: 3,
    },
    {
      date: '2026-12-26',
      label: 'Dec 26',
      url_scans: 3,
      email_scans: 2,
      total_scans: 5,
      phishing_detections: 2,
    },
  ],
  vector_distribution: [
    { key: 'url', name: 'URL Scans', value: 8 },
    { key: 'email', name: 'Email Scans', value: 4 },
  ],
  risk_distribution: [
    { key: 'phishing', name: 'Phishing (High Risk)', value: 5 },
    { key: 'suspicious', name: 'Suspicious (Medium Risk)', value: 3 },
    { key: 'legitimate', name: 'Low Risk (Legitimate)', value: 4 },
  ],
  recent_activity: [
    {
      history_id: 'h-1',
      scan_id: 'u-1',
      scan_type: 'url',
      target_preview: 'http://phish-demo.example.com/login',
      verdict: 'phishing',
      risk_category: 'High Risk',
      risk_score: 95.4,
      created_at: '2026-12-26T12:00:00Z',
    },
  ],
}

const MOCK_EMPTY_ANALYTICS = {
  days: 14,
  summary: {
    total_scans: 0,
    phishing_detections: 0,
    suspicious_detections: 0,
    low_risk_detections: 0,
    url_scans: 0,
    email_scans: 0,
  },
  daily_trends: [
    {
      date: '2026-12-26',
      label: 'Dec 26',
      url_scans: 0,
      email_scans: 0,
      total_scans: 0,
      phishing_detections: 0,
    },
  ],
  vector_distribution: [
    { key: 'url', name: 'URL Scans', value: 0 },
    { key: 'email', name: 'Email Scans', value: 0 },
  ],
  risk_distribution: [
    { key: 'phishing', name: 'Phishing (High Risk)', value: 0 },
    { key: 'suspicious', name: 'Suspicious (Medium Risk)', value: 0 },
    { key: 'legitimate', name: 'Low Risk (Legitimate)', value: 0 },
  ],
  recent_activity: [],
}

describe('Dynamic Security Analytics Dashboard (Day 16)', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('renders live KPIs, charts, recent activity, and timeframe reload', async () => {
    const spy = vi.spyOn(scanApi, 'fetchAnalyticsOverview').mockResolvedValue(MOCK_ANALYTICS)
    const onNavigate = vi.fn()
    const onSelectScan = vi.fn()

    render(<DashboardPage onNavigate={onNavigate} onSelectScan={onSelectScan} />)

    await waitFor(() => {
      expect(screen.getByText('12')).toBeInTheDocument()
    })

    expect(screen.getByText('Total Scans')).toBeInTheDocument()
    expect(screen.getByText('Phishing Detected')).toBeInTheDocument()
    expect(screen.getByText('Suspicious Detections')).toBeInTheDocument()
    expect(screen.getByText('Low-Risk Detections')).toBeInTheDocument()
    expect(screen.getByText('Daily Scan Trends')).toBeInTheDocument()
    expect(screen.getByText('Risk Distribution')).toBeInTheDocument()
    expect(screen.getByText('URL / Email Distribution')).toBeInTheDocument()
    expect(screen.getByText('Recent Activity')).toBeInTheDocument()
    expect(screen.getByText('http://phish-demo.example.com/login')).toBeInTheDocument()

    // Change timeframe to 30 days
    fireEvent.change(screen.getByLabelText(/Analytics timeframe/i), {
      target: { value: '30' },
    })
    await waitFor(() => {
      expect(spy).toHaveBeenLastCalledWith({ days: 30 })
    })

    // Inspect recent activity item
    fireEvent.click(screen.getByRole('button', { name: /Inspect/i }))
    expect(onSelectScan).toHaveBeenCalledWith({ scanType: 'url', scanId: 'u-1' })
  })

  it('handles empty datasets cleanly with scanner CTAs', async () => {
    vi.spyOn(scanApi, 'fetchAnalyticsOverview').mockResolvedValue(MOCK_EMPTY_ANALYTICS)
    const onNavigate = vi.fn()

    render(<DashboardPage onNavigate={onNavigate} onSelectScan={vi.fn()} />)

    await waitFor(() => {
      expect(screen.getByText('No Scans Recorded Yet')).toBeInTheDocument()
    })

    expect(screen.getByText('No scan classifications recorded yet.')).toBeInTheDocument()
    expect(screen.getByText('No URL or email scans recorded yet.')).toBeInTheDocument()
    expect(screen.getByText('No recent scans recorded yet.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Scan URL' }))
    expect(onNavigate).toHaveBeenCalledWith('url-scanner')
  })

  it('displays API error alert with retry support', async () => {
    vi.spyOn(scanApi, 'fetchAnalyticsOverview').mockRejectedValue({
      response: { data: { detail: 'Database temporarily unavailable' } },
    })

    render(<DashboardPage onNavigate={vi.fn()} onSelectScan={vi.fn()} />)

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Database temporarily unavailable')
    })
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
  })
})
