# CyberShield AI — Integration Testing Report (Day 17)

**Date:** 2026-12-26  
**Scope:** End-to-end verification of React + Vite frontend, FastAPI + SQLAlchemy backend, JWT authentication, ML/SHAP inference pipelines, user-scoped scan history, live security analytics, and dead-code cleanup.

---

## 1. Code Cleanup & Deduplication Completed

1. **Removed Unused Day 3 Demo Modules:**
   - Removed `frontend/src/data/demoPreviewData.js`
   - Removed `frontend/src/components/common/DemoPreviewBanner.jsx`
   - Removed `frontend/src/components/charts/ThreatDistributionChart.jsx`
2. **Removed Obsolete Preview Props:**
   - Removed unused `isDemo` prop and `preview` style from `frontend/src/components/common/VerdictBadge.jsx`.
   - Changed default `badgeText` in `frontend/src/components/common/StatCard.jsx` from `'Demo Preview'` to `null`.
3. **Deduplicated Timestamp Formatting:**
   - Extracted shared `formatTimestamp()` into `frontend/src/utils/formatters.js` and reused it across `DashboardPage.jsx`, `HistoryPage.jsx`, and `ScanDetailPage.jsx`.
4. **API Client Timeout Hardening:**
   - Increased Axios `apiClient` timeout in `frontend/src/api/client.js` from `10000` ms to `20000` ms to accommodate cold-start SHAP explanation requests cleanly.

---

## 2. Automated Test Suite Results

### Backend (`pytest`)
- **Command:** `backend\.venv\Scripts\python.exe -m pytest backend\tests -v`
- **Result:** **87 passed** in `46.41s`
- **Covered Modules:**
  - Authentication & RBAC (`test_auth.py`)
  - Database connectivity, Alembic migrations & CRUD (`test_database.py`)
  - Dataset preprocessing & EDA (`test_data_preprocessing.py`)
  - URL feature extraction (`test_url_features.py`)
  - Random Forest & XGBoost URL training (`test_train_url_rf.py`, etc.)
  - Email TF-IDF + Logistic Regression training & validation (`test_email_features_and_training.py`)
  - URL scan API (`test_scan_url_api.py`)
  - SHAP Explainable AI (`test_url_shap_explainer.py`)
  - User-scoped scan history, filters, pagination & isolation (`test_scan_history.py`)
  - Live analytics overview & empty-dataset handling (`test_analytics_api.py`)

### Frontend (`vitest` & `vite build`)
- **Command:** `npm --prefix frontend test`
- **Result:** **4 test files passed, 14 tests passed** in `9.22s`
  - `src/App.test.jsx` (`3` tests): Login, registration/logout, protected route restoration, and sidebar navigation.
  - `src/pages/Scanners.test.jsx` (`5` tests): URL & Email form validation, loading states, live API result rendering, model comparison, SHAP attribution, and error handling.
  - `src/pages/History.test.jsx` (`3` tests): Scan history loading, vector/risk/date/search filters, pagination, `ScanDetailPage` rendering, and `403` error handling.
  - `src/pages/Dashboard.test.jsx` (`3` tests): Live KPI cards, Recharts charts, timeframe switching, empty-dataset CTAs, and error retry handling.
- **Production Build (`npm --prefix frontend run build`):** Built cleanly in `6.86s` (`dist/index.html`, CSS, and JS bundles).

---

## 3. Live Uvicorn End-to-End Integration Matrix

Executed against a live FastAPI Uvicorn server (`127.0.0.1:8017`) with an isolated SQLite database and CORS origin `http://localhost:5173`:

| # | Area | Verified Behavior | Result |
|---|------|-------------------|--------|
| 1 | Registration & Login | `POST /api/v1/auth/register` (`201`), duplicate email (`409`), `POST /api/v1/auth/login` (`200`) | Passed |
| 2 | JWT Authentication | `GET /api/v1/auth/me` (`200`) with Bearer JWT; unauthenticated `GET /api/history` (`401`) | Passed |
| 3 | Database Persistence | `URLScan`, `EmailScan`, `ScanResult`, `ScanHistory`, and `User` persisted via SQLAlchemy | Passed |
| 4 | URL Scanner | `POST /api/scan/url` (`201`), `static_analysis_only=true`, no external URL fetching | Passed |
| 5 | Email Scanner | `POST /api/scan/email` (`201`) using TF-IDF + Logistic Regression | Passed |
| 6 | RF / XGBoost Comparison | Both `xgboost` and `random_forest` prediction details returned on URL scans | Passed |
| 7 | SHAP Explanation | `POST /api/scan/url` inline SHAP + `GET /api/scan/url/{scan_id}/explain?top_n=5` (`200`) | Passed |
| 8 | Scan History & Isolation | `GET /api/history` returns only the authenticated user's scans (`2` vs `0`) | Passed |
| 9 | Analytics Dashboard | `GET /api/analytics/overview?days=14` (`200`) aggregates `total_scans=2`, `14`-day trends, and `recent_activity` | Passed |
| 10 | Error Handling | Cross-user scan access (`403`), unknown scan ID (`404`), invalid URL (`422`), duplicate email (`409`) | Passed |
