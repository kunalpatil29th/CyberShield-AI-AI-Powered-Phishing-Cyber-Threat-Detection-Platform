# CyberShield AI — REST API Design Specification

**Base Prefix:** `/api/v1`  
**Content-Type:** `application/json`  
**Auth Scheme:** `Authorization: Bearer <JWT>`

---

## 1. Standard Conventions

### Error Response Envelope
All `4xx` / `5xx` responses follow a consistent JSON structure:
```json
{
  "detail": "Human-readable error description",
  "error_code": "VALIDATION_ERROR"
}
```

### Pagination Parameters
List endpoints support:
- `page` (int, default `1`, min `1`)
- `page_size` (int, default `20`, min `1`, max `100`)

---

## 2. Health & System Endpoints

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Liveness check returning service status, DB connectivity, and loaded ML model readiness. |

---

## 3. Authentication Endpoints (`/api/v1/auth`)

| Method | Endpoint | Auth | Request Body / Params | Response (`200`/`201`) |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/register` | Public | `{ full_name, email, password }` | `201`: `{ user: { id, full_name, email, role, created_at } }` |
| `POST` | `/api/v1/auth/login` | Public | `{ email, password }` | `200`: `{ access_token, token_type: "bearer", expires_in, user }` |
| `GET` | `/api/v1/auth/me` | Bearer | — | `200`: `{ id, full_name, email, role, is_active, created_at }` |

---

## 4. User Profile Endpoints (`/api/v1/users`)

| Method | Endpoint | Auth | Request Body | Response (`200`) |
| :--- | :--- | :--- | :--- | :--- |
| `PATCH` | `/api/v1/users/me` | Bearer | `{ full_name }` | Updated user profile |
| `POST` | `/api/v1/users/me/password` | Bearer | `{ current_password, new_password }` | `{ message: "Password updated successfully" }` |

---

## 5. Phishing Detection & Scan History (`/api/v1/scans`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/scans/url` | Bearer | Statically analyzes a submitted URL using RF + XGBoost + SHAP and persists the scan. |
| `POST` | `/api/v1/scans/email` | Bearer | Statically analyzes email subject/sender/body using TF-IDF + RF + XGBoost + SHAP and persists the scan. |
| `GET` | `/api/v1/scans` | Bearer | Paginated scan history for the current user (`scan_type`, `verdict`, `search`, `date_from`, `date_to`). |
| `GET` | `/api/v1/scans/{scan_id}` | Bearer | Full scan details including extracted features and SHAP explanation (owner or admin only). |
| `DELETE` | `/api/v1/scans/{scan_id}` | Bearer | Deletes a specific scan owned by the user (or admin). |

### Example: `POST /api/v1/scans/url`
**Request:**
```json
{
  "url": "http://secure-login-paypal-verify.example.com/auth?session=9823"
}
```
**Response (`201 Created`):**
```json
{
  "id": "b6d9b3a4-4e8f-4c2b-9f1a-0d2c3e4f5a6b",
  "scan_type": "url",
  "input_preview": "http://secure-login-paypal-verify.example.com/auth?session=9823",
  "verdict": "phishing",
  "risk_score": 89.4,
  "models": {
    "random_forest": {
      "prediction": "phishing",
      "phishing_probability": 0.87
    },
    "xgboost": {
      "prediction": "phishing",
      "phishing_probability": 0.918
    },
    "models_agree": true
  },
  "extracted_features": {
    "url_length": 63,
    "has_https": 0,
    "subdomain_count": 2,
    "suspicious_keyword_count": 3,
    "url_entropy": 4.38
  },
  "shap_explanation": {
    "base_value": 0.48,
    "top_features": [
      { "feature": "has_https", "value": 0, "shap_value": 0.21, "impact": "increases_risk" },
      { "feature": "suspicious_keyword_count", "value": 3, "shap_value": 0.19, "impact": "increases_risk" },
      { "feature": "subdomain_count", "value": 2, "shap_value": 0.11, "impact": "increases_risk" }
    ]
  },
  "latency_ms": 42,
  "created_at": "2026-12-23T15:00:00Z"
}
```

### Example: `POST /api/v1/scans/email`
**Request:**
```json
{
  "subject": "Urgent: Verify your corporate payroll account immediately",
  "sender": "payroll-support@example-verify.com",
  "body": "Your account will be suspended in 24 hours unless you verify your password here..."
}
```
**Validation Rules:**
- `url`: Non-empty string, max `2048` chars, must parse cleanly with valid hostname characters; no network request performed.
- `email`: `subject` max `500` chars, `sender` max `320` chars, `body` non-empty string, min `10` chars, max `25000` chars.

---

## 6. Threat Analytics & Model Insights (`/api/v1/analytics` & `/api/v1/models`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/analytics/overview` | Bearer | User-scoped summary: total scans, phishing/suspicious/legitimate counts, average risk score, URL vs Email split. |
| `GET` | `/api/v1/analytics/trends` | Bearer | Time-series daily scan & threat counts (`days=7|30|90`). |
| `GET` | `/api/v1/analytics/top-indicators` | Bearer | Most frequent risk-driving features/keywords observed across the user's flagged scans. |
| `GET` | `/api/v1/models/metrics` | Bearer | Real persisted evaluation metrics (Accuracy, Precision, Recall, F1, ROC-AUC, confusion matrix, dataset details) for RF & XGBoost across URL and Email tasks. |

---

## 7. Security Reports (`/api/v1/reports`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/reports` | Bearer | Generates & persists a `single_scan` or `summary` security report for the user. |
| `GET` | `/api/v1/reports` | Bearer | Lists previously generated reports for the current user. |
| `GET` | `/api/v1/reports/{report_id}` | Bearer | Fetches full report payload. |
| `GET` | `/api/v1/reports/{report_id}/export` | Bearer | Exports report in `format=json` or `format=csv` with `Content-Disposition: attachment`. |

---

## 8. Admin Endpoints (`/api/v1/admin`)

All `/api/v1/admin/*` endpoints require `role == "admin"` (`403 Forbidden` otherwise).

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/admin/overview` | Admin | Platform-wide telemetry: total users, active users, total scans, global threat rate, model status. |
| `GET` | `/api/v1/admin/users` | Admin | Paginated user directory with search and role/status filters. |
| `PATCH` | `/api/v1/admin/users/{user_id}` | Admin | Updates `is_active` or `role` (prevents admin from disabling/demoting themselves). |
| `GET` | `/api/v1/admin/scans` | Admin | System-wide paginated scan log across all users (`verdict`, `scan_type`). |
| `GET` | `/api/v1/admin/audit-logs` | Admin | Paginated audit trail of authentication, admin actions, and report generation. |
