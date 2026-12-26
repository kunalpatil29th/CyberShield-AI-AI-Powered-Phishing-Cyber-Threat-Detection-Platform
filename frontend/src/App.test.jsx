import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import * as authApi from './api/authApi'
import * as client from './api/client'
import * as scanApi from './api/scanApi'
import { AuthProvider } from './context/AuthContext'

function renderWithAuth() {
  return render(
    <AuthProvider>
      <App />
    </AuthProvider>,
  )
}

describe('CyberShield AI Authentication & Protected SaaS UI', () => {
  beforeEach(() => {
    window.localStorage.clear()
    window.location.hash = ''
    vi.restoreAllMocks()
    vi.spyOn(client, 'fetchHealthStatus').mockResolvedValue({
      status: 'ok',
      service: 'CyberShield AI API',
      version: '0.1.0',
      environment: 'development',
      timestamp: '2026-12-24T01:30:00Z',
      ml_models_ready: false,
      latencyMs: 14,
    })
  })

  it('shows Login page by default when unauthenticated and validates form inputs', async () => {
    vi.spyOn(scanApi, 'fetchScanHistory').mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      page_size: 10,
      total_pages: 1,
    })
    vi.spyOn(scanApi, 'fetchAnalyticsOverview').mockResolvedValue({
      days: 14,
      summary: {
        total_scans: 0,
        phishing_detections: 0,
        suspicious_detections: 0,
        low_risk_detections: 0,
        url_scans: 0,
        email_scans: 0,
      },
      daily_trends: [],
      vector_distribution: [],
      risk_distribution: [],
      recent_activity: [],
    })

    renderWithAuth()

    expect(screen.getByText('Sign in to the Threat Detection Console')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }))
    expect(screen.getByText('Please enter a valid email address.')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Email Address'), {
      target: { value: 'alice@example.com' },
    })
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'StrongPass1' },
    })

    vi.spyOn(authApi, 'loginUser').mockResolvedValue({
      access_token: 'jwt-token-123',
      token_type: 'bearer',
      expires_in: 3600,
      user: {
        id: 'user-1',
        full_name: 'Alice Defender',
        email: 'alice@example.com',
        role: 'user',
        is_active: true,
        created_at: '2026-12-24T01:30:00Z',
      },
    })

    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }))

    await waitFor(() => {
      expect(screen.getByText('Total Scans')).toBeInTheDocument()
      expect(screen.getByText(/API Online \(14 ms\)/i)).toBeInTheDocument()
    })

    expect(window.localStorage.getItem(client.TOKEN_STORAGE_KEY)).toBe('jwt-token-123')
  })

  it('validates registration form and registers + logs in user cleanly', async () => {
    vi.spyOn(scanApi, 'fetchScanHistory').mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      page_size: 10,
      total_pages: 1,
    })
    vi.spyOn(scanApi, 'fetchAnalyticsOverview').mockResolvedValue({
      days: 14,
      summary: {
        total_scans: 0,
        phishing_detections: 0,
        suspicious_detections: 0,
        low_risk_detections: 0,
        url_scans: 0,
        email_scans: 0,
      },
      daily_trends: [],
      vector_distribution: [],
      risk_distribution: [],
      recent_activity: [],
    })

    renderWithAuth()

    fireEvent.click(screen.getByRole('button', { name: 'Create an account' }))
    expect(screen.getByText('Join CyberShield AI Security Console')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Full Name'), { target: { value: 'Kunal Analyst' } })
    fireEvent.change(screen.getByLabelText('Email Address'), {
      target: { value: 'kunal@example.com' },
    })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'weak' } })
    fireEvent.change(screen.getByLabelText('Confirm Password'), { target: { value: 'weak' } })

    fireEvent.click(screen.getByRole('button', { name: 'Create Account' }))
    expect(screen.getByText('Password must be at least 8 characters long.')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'StrongPass123' } })
    fireEvent.change(screen.getByLabelText('Confirm Password'), {
      target: { value: 'StrongPass123' },
    })

    const mockUser = {
      id: 'user-2',
      full_name: 'Kunal Analyst',
      email: 'kunal@example.com',
      role: 'user',
      is_active: true,
      created_at: '2026-12-24T01:30:00Z',
    }
    vi.spyOn(authApi, 'registerUser').mockResolvedValue({
      message: 'Account registered successfully.',
      user: mockUser,
    })
    vi.spyOn(authApi, 'loginUser').mockResolvedValue({
      access_token: 'jwt-reg-token',
      token_type: 'bearer',
      expires_in: 3600,
      user: mockUser,
    })

    fireEvent.click(screen.getByRole('button', { name: 'Create Account' }))

    await waitFor(() => {
      expect(screen.getByText('Total Scans')).toBeInTheDocument()
      expect(screen.getByText(/API Online \(14 ms\)/i)).toBeInTheDocument()
    })

    // Verify Logout returns to Login page and clears token
    fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0])
    expect(screen.getByText('Sign in to the Threat Detection Console')).toBeInTheDocument()
    expect(window.localStorage.getItem(client.TOKEN_STORAGE_KEY)).toBeNull()
  })

  it('restores authenticated session and supports scanner, history, and settings navigation', async () => {
    window.localStorage.setItem(client.TOKEN_STORAGE_KEY, 'existing-jwt')
    vi.spyOn(authApi, 'fetchCurrentUser').mockResolvedValue({
      id: 'user-1',
      full_name: 'Alice Defender',
      email: 'alice@example.com',
      role: 'user',
      is_active: true,
      created_at: '2026-12-24T01:30:00Z',
    })

    vi.spyOn(scanApi, 'fetchScanHistory').mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      page_size: 10,
      total_pages: 1,
    })
    vi.spyOn(scanApi, 'fetchAnalyticsOverview').mockResolvedValue({
      days: 14,
      summary: {
        total_scans: 0,
        phishing_detections: 0,
        suspicious_detections: 0,
        low_risk_detections: 0,
        url_scans: 0,
        email_scans: 0,
      },
      daily_trends: [],
      vector_distribution: [],
      risk_distribution: [],
      recent_activity: [],
    })

    renderWithAuth()

    await waitFor(() => {
      expect(screen.getByText('Total Scans')).toBeInTheDocument()
      expect(screen.getByText(/API Online \(14 ms\)/i)).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'URL Scanner' }))
    expect(screen.getByText('Static URL Threat Inspector')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Email Scanner' }))
    expect(screen.getByText('Static Email Content Inspector')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Scan History' }))
    await waitFor(() => {
      expect(screen.getByText('Inspection Archive')).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'Settings' }))
    expect(screen.getByText('Authenticated Analyst Profile')).toBeInTheDocument()
  })
})
