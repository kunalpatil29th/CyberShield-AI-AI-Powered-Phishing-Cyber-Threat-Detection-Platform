# CyberShield AI — System Architecture

**Version:** 1.0  
**Phase:** Day 1 — Architecture & Design

---

## 1. Architectural Overview

CyberShield AI follows a **modular 3-tier client–server architecture** coupled with an **offline-trained, in-process ML inference & XAI engine**:

1. **Presentation Layer (Frontend):** React + Vite SPA styled with Tailwind CSS, using Axios for API communication, Lucide React for iconography, and Recharts for threat telemetry and SHAP visualizations. Deployed on **Vercel**.
2. **Application & Inference Layer (Backend):** Python + FastAPI REST API organized into clean service boundaries (Auth, Scan Orchestration, Feature Extraction, ML Inference, SHAP Explainability, Analytics, Reporting, Admin). Deployed on **Render**.
3. **Persistence Layer (Database & Model Artifacts):** Managed **PostgreSQL** via SQLAlchemy ORM for transactional data (users, scans, model metadata, reports, audit logs), alongside versioned serialized ML artifacts (`Random Forest`, `XGBoost`, `TF-IDF Vectorizer`, `metadata.json`) loaded into memory on application startup.

```text
+-----------------------------------------------------------------------+
|                        CLIENT (Browser / SPA)                         |
|   React + Vite + Tailwind CSS + Axios + Lucide React + Recharts       |
|   [Auth] [Dashboard] [URL Scan] [Email Scan] [History] [Reports]      |
|   [Model Comparison] [Profile] [Admin Console]                        |
+-----------------------------------+-----------------------------------+
                                    | HTTPS (REST JSON + Bearer JWT)
                                    v
+-----------------------------------------------------------------------+
|                   BACKEND API (FastAPI on Render)                     |
|  +-----------------+  +--------------------+  +--------------------+  |
|  | Auth & RBAC     |  | Input Validation   |  | Rate & Safety      |  |
|  | (JWT + bcrypt)  |  | (Pydantic v2)      |  | Guards (Static)    |  |
|  +--------+--------+  +---------+----------+  +---------+----------+  |
|           |                     |                       |             |
|           v                     v                       v             |
|  +-----------------------------------------------------------------+  |
|  |                       Service Layer                             |  |
|  |  AuthService | ScanService | AnalyticsService | ReportService   |  |
|  |  AdminService | UserService                                     |  |
|  +--------------------------------+--------------------------------+  |
|                                   |                                   |
|                                   v                                   |
|  +-----------------------------------------------------------------+  |
|  |                  ML & Explainability Engine                     |  |
|  |  +------------------------+   +------------------------------+  |  |
|  |  | URL Static Extractor   |   | Email NLP & Feature Extractor|  |  |
|  |  +-----------+------------+   +--------------+---------------+  |  |
|  |              |                               |                  |  |
|  |              v                               v                  |  |
|  |  [RF + XGBoost URL Models]       [TF-IDF + RF/XGB Email Models] |  |
|  |              |                               |                  |  |
|  |              +---------------+---------------+                  |  |
|  |                              v                                  |  |
|  |                    SHAP TreeExplainer Engine                    |  |
|  +-----------------------------------------------------------------+  |
+-----------------------------------+-----------------------------------+
                                    | SQLAlchemy ORM (psycopg / asyncpg)
                                    v
+-----------------------------------------------------------------------+
|                  DATABASE (Managed PostgreSQL on Render)              |
|  users | scan_records | model_metadata | security_reports | audit_logs|
+-----------------------------------------------------------------------+
```

---

## 2. Frontend Modules (`frontend/`)

Planned modular structure using React, Vite, Tailwind CSS, Axios, Lucide React, and Recharts:

```text
frontend/
├── src/
│   ├── api/                  # Axios instance, JWT interceptor, typed endpoint clients
│   │   ├── client.js
│   │   ├── authApi.js
│   │   ├── scanApi.js
│   │   ├── analyticsApi.js
│   │   ├── reportApi.js
│   │   └── adminApi.js
│   ├── context/              # Global auth state & theme/notification context
│   │   └── AuthContext.jsx
│   ├── components/
│   │   ├── layout/           # AppShell, Sidebar, TopNavbar, ProtectedRoute, AdminRoute
│   │   ├── common/           # RiskBadge, StatCard, DataTable, LoadingSpinner, EmptyState, AlertBanner
│   │   ├── charts/           # ThreatTrendChart, VerdictPieChart, ShapFeatureChart, ModelCompareChart
│   │   └── scanners/         # UrlScanForm, EmailScanForm, ScanResultPanel, ModelComparisonCard
│   ├── pages/
│   │   ├── LoginPage.jsx
│   │   ├── RegisterPage.jsx
│   │   ├── DashboardPage.jsx
│   │   ├── UrlScannerPage.jsx
│   │   ├── EmailScannerPage.jsx
│   │   ├── ScanHistoryPage.jsx
│   │   ├── ModelInsightsPage.jsx
│   │   ├── ReportsPage.jsx
│   │   ├── ProfilePage.jsx
│   │   └── AdminDashboardPage.jsx
│   ├── utils/                # Formatters, input validators, CSV/JSON download helpers
│   └── App.jsx
└── tests/                    # Vitest + React Testing Library component & flow tests
```

### Key Frontend Module Responsibilities
- **`api/client.js`:** Centralizes `VITE_API_BASE_URL`, attaches `Authorization: Bearer <token>`, handles `401` token expiry redirects cleanly.
- **`context/AuthContext.jsx`:** Persists session token safely, fetches `/api/v1/auth/me`, exposes `login`, `register`, `logout`, and role helpers.
- **`components/scanners/`:** Client-side input sanity checks (length, non-empty URL/email fields), dual-model comparison UI (RF vs. XGBoost), and SHAP attribution bar chart rendering top positive (phishing) and negative (legitimate) drivers.
- **`components/charts/`:** Responsive Recharts containers (`ResponsiveContainer`) for time-series threat trends, verdict breakdowns, and SHAP feature attributions.

---

## 3. Backend Modules (`backend/`)

Planned modular FastAPI architecture:

```text
backend/
├── app/
│   ├── main.py               # FastAPI factory, lifespan model loading, CORS, routers
│   ├── core/
│   │   ├── config.py         # Pydantic BaseSettings loading env vars
│   │   ├── security.py       # bcrypt hashing, JWT create/verify
│   │   └── exceptions.py     # Custom domain exceptions & global HTTP handlers
│   ├── db/
│   │   ├── base.py           # DeclarativeBase & metadata
│   │   ├── session.py        # SQLAlchemy engine & SessionLocal dependency
│   │   └── models.py         # ORM entities
│   ├── schemas/              # Pydantic v2 request/response contracts
│   │   ├── auth.py
│   │   ├── user.py
│   │   ├── scan.py
│   │   ├── analytics.py
│   │   ├── report.py
│   │   └── admin.py
│   ├── api/
│   │   ├── deps.py           # get_db, get_current_user, require_admin
│   │   └── v1/
│   │       ├── router.py
│   │       ├── auth.py
│   │       ├── scans.py
│   │       ├── analytics.py
│   │       ├── models_info.py
│   │       ├── reports.py
│   │       ├── users.py
│   │       └── admin.py
│   ├── services/
│   │   ├── auth_service.py
│   │   ├── scan_service.py
│   │   ├── analytics_service.py
│   │   ├── report_service.py
│   │   └── admin_service.py
│   └── ml/
│       ├── url_features.py   # Pure static lexical/structural URL feature extractor
│       ├── email_features.py # Static email text cleaner, structural extractor & TF-IDF wrapper
│       ├── model_registry.py # Singleton loader for RF, XGBoost, Vectorizers & metrics JSON
│       ├── predictor.py      # Runs RF & XGBoost inference + verdict aggregation
│       └── explainer.py      # SHAP TreeExplainer wrapper producing top feature attributions
├── ml_pipeline/              # Offline reproducible training & evaluation scripts
│   ├── datasets/             # Dataset download/manifest notes (raw CSVs gitignored if large)
│   ├── train_url_models.py
│   ├── train_email_models.py
│   └── evaluate.py
├── artifacts/                # Saved trained models & genuine evaluation JSON reports
├── alembic/                  # Database migrations
└── tests/                    # Pytest unit & integration tests
```

---

## 4. Machine Learning & Explainability Pipeline

### 4.1 Strict ML Engineering Rules
- **No fabricated metrics or hardcoded verdicts:** Every prediction comes directly from serialized trained `scikit-learn` (`RandomForestClassifier`) and `xgboost` (`XGBClassifier`) models.
- **Documented Public Datasets:**
  - **URL Dataset:** Publicly documented phishing/benign URL corpus (e.g., PhiUSIIL Phishing URL Dataset / Mendeley Phishing URLs / PhishTank + Tranco benign URLs), with exact source, license, split sizes, and preprocessing recorded in training metadata.
  - **Email Dataset:** Publicly documented phishing/legitimate email corpus (e.g., Nazario Phishing Corpus + Enron/SpamAssassin ham or Kaggle Phishing Email dataset), cleaned and deduplicated prior to splitting.
- **Zero Execution Guarantee:** Feature extractors operate strictly on raw strings using Python `urllib.parse`, regex, `math.log2` (Shannon entropy), and `scikit-learn` TF-IDF—never performing DNS lookups (unless optional/explicitly disabled in safe offline mode; default = zero network I/O), HTTP GETs, or attachment execution.

### 4.2 URL Detection Pipeline
1. **Static URL Parsing (`url_features.py`):**
   - Length metrics: `url_length`, `hostname_length`, `path_length`, `query_length`.
   - Structural counts: `dot_count`, `hyphen_count`, `underscore_count`, `slash_count`, `question_count`, `equal_count`, `at_symbol_count`, `ampersand_count`, `digit_count`, `subdomain_count`.
   - Security & obfuscation indicators: `has_https`, `has_ip_address`, `has_punycode`, `has_port`, `is_shortener_domain`, `suspicious_tld_flag`, `suspicious_keyword_count` (e.g., `login`, `verify`, `secure`, `update`, `banking`, `account`), `url_entropy`, `hostname_entropy`, `digit_letter_ratio`.
2. **Dual-Model Training (`train_url_models.py`):**
   - Deduplicate URLs and perform stratified 80/20 train/test split (with 5-fold cross-validation on training fold).
   - Train `RandomForestClassifier` and `XGBClassifier` on identical feature matrices and split indices for fair apples-to-apples comparison.
   - Persist `url_rf.joblib`, `url_xgb.json` (or `.joblib`), `url_feature_names.json`, and `url_metrics.json`.

### 4.3 Email Detection Pipeline
1. **Static Email Preprocessing (`email_features.py`):**
   - Safely strip HTML tags via regex/BeautifulSoup text extraction (never render/execute scripts), normalize whitespace, extract embedded URL counts and suspicious URL presence statically.
   - Extract engineered structural features: `char_count`, `word_count`, `uppercase_ratio`, `exclamation_count`, `currency_symbol_count`, `embedded_url_count`, `has_ip_url`, `urgency_keyword_count`, `credential_keyword_count`, `has_reply_to_mismatch` (if headers provided).
   - Vectorize cleaned body + subject using `TfidfVectorizer` (e.g., `max_features=3000`, `ngram_range=(1, 2)`, `stop_words='english'`).
2. **Dual-Model Training (`train_email_models.py`):**
   - Concatenate TF-IDF matrix with scaled/numeric structural email features via `scipy.sparse.hstack` / `ColumnTransformer`.
   - Stratified train/test split; train `RandomForestClassifier` and `XGBClassifier` on identical splits.
   - Persist `email_tfidf.joblib`, `email_rf.joblib`, `email_xgb.joblib`, `email_feature_names.json`, and `email_metrics.json`.

### 4.4 Explainable AI (SHAP) Pipeline (`explainer.py`)
- Uses `shap.TreeExplainer` initialized once on startup for the loaded tree models (with `XGBClassifier` as primary explainer and optional RF comparison).
- For **URL scans:** Maps SHAP values back to exact human-readable feature names and input values (e.g., `url_entropy = 4.31 (+0.42 risk)`).
- For **Email scans:** Maps SHAP values across both structural indicators and top TF-IDF n-gram tokens present in the email, returning the top `N` (e.g., top 8–10) contributing signals with direction (`increases_phishing_risk` vs `supports_legitimate`) and magnitude.
- Verdict fusion logic:
  - Primary probability `P_primary` (or weighted/consensus score from RF & XGBoost) maps to:
    - `>= 0.70` → **Phishing**
    - `0.40 – 0.69` → **Suspicious**
    - `< 0.40` → **Legitimate**
  - `risk_score = round(P_consensus * 100, 2)`

---

## 5. Database Entities (PostgreSQL)

All tables use explicit constraints, indexes on query keys, and UTC timestamps.

```text
+-------------------+       1:N       +------------------------+
|       users       |---------------->|      scan_records      |
+-------------------+                 +------------------------+
| PK id (UUID)      |                 | PK id (UUID)           |
|    full_name      |                 | FK user_id -> users.id |
| UQ email          |                 |    scan_type (url/email|
|    hashed_password|                 |    input_preview       |
|    role           |                 |    input_hash (SHA256) |
|    is_active      |                 |    verdict             |
|    created_at     |                 |    risk_score          |
|    updated_at     |                 |    rf_prediction       |
+-------------------+                 |    rf_probability      |
        |                             |    xgb_prediction      |
        | 1:N                         |    xgb_probability     |
        v                             |    models_agree        |
+-------------------+                 |    extracted_features  |
| security_reports  |                 |    shap_explanation    |
+-------------------+                 |    latency_ms          |
| PK id (UUID)      |                 |    created_at          |
| FK user_id        |                 +------------------------+
| FK scan_id (null) |                             ^
|    report_type    |-----------------------------+ (optional 1:N)
|    title          |
|    report_payload |
|    created_at     |
+-------------------+

+------------------------+            +------------------------+
|     model_metadata     |            |       audit_logs       |
+------------------------+            +------------------------+
| PK id (UUID)           |            | PK id (UUID)           |
|    task_type (url/email|            | FK actor_user_id (null)|
|    model_name (rf/xgb) |            |    action              |
|    version             |            |    target_type         |
|    dataset_name        |            |    target_id           |
|    sample_count        |            |    details (JSONB)     |
|    accuracy            |            |    created_at          |
|    precision_score     |            +------------------------+
|    recall_score        |
|    f1_score            |
|    roc_auc             |
|    confusion_matrix    |
|    is_active           |
|    trained_at          |
+------------------------+
```

### Entity Notes
- **`users`:** Stores `role` (`user` | `admin`), `is_active` boolean, and `bcrypt` password hash.
- **`scan_records`:** Stores `input_preview` (safely truncated display string), `input_hash` (SHA-256 for deduplication/audit without storing raw oversized payloads), dual-model outputs (`rf_*`, `xgb_*`), JSONB `extracted_features`, and JSONB `shap_explanation`.
- **`model_metadata`:** Seeded/synced from genuine ML training output JSONs so the API and Admin/Model Insights pages reflect real metrics.
- **`security_reports`:** Persists generated single-scan or period-summary reports for reproducible download and history.
- **`audit_logs`:** Records security-relevant actions (user registration, login failures/success, role/status updates by admins, report generation, scan deletions).

---

## 6. Authentication & Authorization Workflow

1. **Registration (`POST /api/v1/auth/register`):**
   - Validates `full_name`, `email`, and password complexity via Pydantic.
   - Checks uniqueness of normalized lowercase `email`.
   - Hashes password with `bcrypt` (`passlib` or `bcrypt` directly, cost factor 12).
   - Creates `users` record with default `role="user"` (admin roles are never self-assigned via public registration).
2. **Login (`POST /api/v1/auth/login`):**
   - Looks up user by email, verifies password against `hashed_password` using constant-time `bcrypt` verification, and verifies `is_active=True`.
   - Issues signed JWT (`HS256`, secret from `JWT_SECRET_KEY` env var) containing `sub` (user UUID), `role`, `iat`, and `exp` (e.g., 60 minutes, configurable).
3. **Request Authorization (`deps.py`):**
   - `get_current_user` extracts `Authorization: Bearer <token>`, validates signature & expiry, loads user from DB, confirms `is_active=True`.
   - `require_admin` verifies `current_user.role == "admin"`, returning `403 Forbidden` otherwise.
   - Ownership checks ensure non-admin users can only read/delete their own `scan_records` and `security_reports`.

---

## 7. Deployment Architecture (Render + Vercel)

```text
  [User Browser]
        |
        +---> HTTPS ---> [Vercel Edge / CDN]
        |                React + Vite Static Build
        |                Env: VITE_API_BASE_URL=https://cybershield-api.onrender.com
        |
        +---> HTTPS API Calls ---> [Render Web Service (Python / FastAPI)]
                                   uvicorn app.main:app --host 0.0.0.0 --port $PORT
                                   Pre-built ML artifacts in repo/build image
                                   Env: DATABASE_URL, JWT_SECRET_KEY, CORS_ORIGINS
                                          |
                                          v
                                   [Render Managed PostgreSQL]
                                   Automated TLS connection via DATABASE_URL
```

### Environment Variables Strategy
- **Backend (`.env` / Render Dashboard):**
  - `APP_ENV`, `DATABASE_URL`, `JWT_SECRET_KEY`, `JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `CORS_ORIGINS`, `MODEL_ARTIFACTS_DIR`
- **Frontend (`.env` / Vercel Dashboard):**
  - `VITE_API_BASE_URL`
- **Security rule:** `.env` files are strictly gitignored; only `.env.example` templates are committed.
