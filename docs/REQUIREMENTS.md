# CyberShield AI — Requirements & Problem Definition

**Version:** 1.0  
**Phase:** Day 1 — Architecture & Specification  
**Project Type:** B.Tech AIML Minor Project (20-Day Execution Plan)

---

## 1. Problem Statement

Phishing remains one of the most prevalent initial-access vectors in modern cyberattacks, targeting individuals and organizations through deceptive URLs (credential harvesting, typosquatting, homograph attacks, shortened or obfuscated links) and social-engineering emails (urgent pretexting, spoofed sender patterns, malicious embedded links).

Traditional rule-based and blocklist-only defenses suffer from three key limitations:
1. **Zero-day evasion:** Static blocklists fail against newly registered or dynamically generated phishing domains and freshly worded phishing campaigns.
2. **Lack of transparency:** Black-box classifiers output a binary label without explaining *why* a URL or email was flagged, limiting analyst trust and user awareness.
3. **Fragmented tooling:** End-users and junior security analysts rarely have a unified, safe, interactive platform that combines static URL analysis, static email NLP analysis, multi-model verification, explainability, and historical threat reporting without executing untrusted payloads.

**CyberShield AI** addresses these gaps by providing a full-stack, static-analysis AI cybersecurity platform that detects phishing URLs and phishing emails using trained **Random Forest** and **XGBoost** models, explains every prediction with **SHAP (SHapley Additive exPlanations)**, tracks scan history and threat analytics in **PostgreSQL**, and enforces strict safe-handling boundaries (no URL execution, no attachment execution).

---

## 2. Project Objectives

1. **Accurate Dual-Vector Phishing Detection:** Build separate, real ML pipelines trained on documented public datasets for (a) Phishing URL detection via lexical/structural feature extraction and (b) Phishing Email detection via TF-IDF NLP + structural threat indicators.
2. **Multi-Model Benchmarking & Comparison:** Train and evaluate both **Random Forest** and **XGBoost** classifiers for each modality, surfacing side-by-side predictions, probabilities, and genuine test-set evaluation metrics (Accuracy, Precision, Recall, F1-Score, ROC-AUC).
3. **Explainable AI (XAI):** Integrate **SHAP** (`TreeExplainer`) into the inference pipeline to highlight the top features/tokens pushing each prediction toward *Phishing* or *Legitimate*.
4. **Safe-by-Design Analysis:** Perform 100% static inspection of submitted URLs and email text/headers—never fetching, rendering, or executing submitted URLs, scripts, or attachments.
5. **Production-Style Full-Stack Platform:** Deliver a modular **FastAPI** backend with **JWT + bcrypt** authentication, role-based access control (`user` / `admin`), **PostgreSQL** persistence, and a responsive **React + Vite + Tailwind CSS** cybersecurity dashboard.
6. **Actionable Reporting & Telemetry:** Provide scan history, interactive **Recharts** threat analytics, downloadable security reports, user profile management, and an admin oversight console.
7. **Automated Quality & Cloud Readiness:** Cover core backend, ML, and frontend modules with automated tests (`pytest`, frontend testing tools) and prepare deployment configurations for **Render** and **Vercel**.

---

## 3. Scope & Non-Goals

### In Scope
- User registration, login, JWT session management, and profile updates.
- Static Phishing URL scanning and risk scoring (RF + XGBoost + SHAP).
- Static Phishing Email scanning (subject, sender metadata, body text) and risk scoring (RF + XGBoost + SHAP).
- Persistent scan history with search, filtering, and detailed XAI inspection.
- Threat analytics dashboard and downloadable security reports (JSON/CSV/printable summary).
- Admin dashboard for user oversight, system-wide scan statistics, audit logs, and real ML evaluation benchmarks.

### Out of Scope (Strict Safety & 20-Day Feasibility Boundaries)
- Live headless browsing, sandboxing, or HTTP fetching of submitted URLs.
- Executing, parsing binary macros of, or detaining executable email attachments.
- Real-time SMTP/IMAP mail server proxying or browser extension packaging (can be noted as future work).
- Fabricated metrics, hardcoded ML verdicts, or synthetic accuracy claims.

---

## 4. Functional Requirements

### FR-1: Authentication & User Management
- **FR-1.1:** Users can register with `full_name`, `email`, and `password` (validated for format and strength; hashed with `bcrypt`).
- **FR-1.2:** Users can log in with `email` and `password` to receive a signed **JWT** access token.
- **FR-1.3:** Protected routes verify JWT validity, user active status, and user role (`user` or `admin`).
- **FR-1.4:** Authenticated users can view and update their profile (`full_name`, password change) via dedicated profile endpoints and UI.

### FR-2: Phishing URL Detection
- **FR-2.1:** Users can submit a URL string (validated for length, scheme/structure, and sanitized before processing).
- **FR-2.2:** The backend extracts static lexical and structural URL features without performing any outbound network connection or execution.
- **FR-2.3:** Both trained **Random Forest** and **XGBoost** URL models produce class predictions and phishing probability scores.
- **FR-2.4:** The platform computes a unified verdict (`Phishing`, `Suspicious`, or `Legitimate`) and a `0–100` risk score based on configured probability thresholds.
- **FR-2.5:** **SHAP** generates per-feature contribution values for the submitted URL, identifying top risk-increasing and risk-decreasing signals.

### FR-3: Phishing Email Detection
- **FR-3.1:** Users can submit email content (`subject`, optional `sender`, `body`, and optional raw header snippet) within validated size limits.
- **FR-3.2:** The backend extracts TF-IDF n-gram features and static email indicators (urgency cues, credential/financial keywords, link counts, IP-based URLs, mismatched display cues) without executing HTML, scripts, or attachments.
- **FR-3.3:** Both trained **Random Forest** and **XGBoost** email models produce independent predictions and probability scores.
- **FR-3.4:** **SHAP** computes top contributing tokens and structural features explaining the classification.

### FR-4: Model Comparison & Transparency
- **FR-4.1:** Every scan result displays side-by-side **Random Forest vs. XGBoost** prediction, confidence/probability, and agreement status.
- **FR-4.2:** A dedicated Model Performance view displays genuine stored evaluation metrics (Accuracy, Precision, Recall, F1, ROC-AUC, confusion matrix, dataset provenance) produced during offline model training.

### FR-5: Scan History & Security Reports
- **FR-5.1:** Every authenticated scan is saved in PostgreSQL with timestamp, input preview, SHA-256 input hash, model outputs, extracted features, and SHAP explanations.
- **FR-5.2:** Users can browse, search, filter (by `scan_type`, `verdict`, date range), inspect, and delete their own scan records.
- **FR-5.3:** Users can generate and download structured **Security Reports** for individual scans or aggregated date-range summaries (JSON/CSV export and formatted UI report view).

### FR-6: Threat Analytics Dashboard
- **FR-6.1:** The dashboard presents user-scoped KPIs (total scans, phishing detected, suspicious rate, average risk score).
- **FR-6.2:** Interactive **Recharts** visualizations display scan volume over time, verdict breakdown, URL vs. Email threat distribution, and top recurring risk indicators.

### FR-7: Admin Dashboard
- **FR-7.1:** Admin users can view platform-wide metrics (total users, active users, total scans, threat ratio, recent audit events).
- **FR-7.2:** Admin users can list users, activate/deactivate accounts, and adjust roles (with safeguards preventing self-lockout).
- **FR-7.3:** Admin users can inspect model registry metadata and system audit logs.

---

## 5. Non-Functional Requirements

### NFR-1: Security & Safety
- Passwords must be hashed using `bcrypt` with per-password salts; plaintext passwords are never logged or stored.
- JWT signing keys, database URLs, and CORS origins must be loaded exclusively from environment variables.
- Submitted URLs and emails must **never** be fetched, dereferenced, rendered as active HTML, or executed.
- All API inputs must be strictly validated using **Pydantic v2** schemas with explicit length/type bounds; SQLAlchemy ORM parameterized queries must prevent SQL injection.
- Security headers and strict CORS allowlists must be enforced in production.

### NFR-2: Performance & Latency
- Static URL inference + SHAP explanation should complete in **< 500 ms** on warm loaded models.
- Static Email TF-IDF inference + SHAP explanation should complete in **< 1,000 ms** for standard email payloads (up to 20,000 characters).
- Trained ML artifacts (`.joblib` / `.json`) are loaded once at FastAPI startup via lifespan hooks rather than per request.

### NFR-3: Reliability & Maintainability
- Modular separation across `api`, `core`, `models`, `schemas`, `services`, and `ml` layers on the backend, and `pages`, `components`, `services`, `context`, and `utils` on the frontend.
- Automated test coverage for auth, input validation, feature extraction, ML inference, SHAP formatting, API endpoints, and core frontend components.
- Clear error handling returning structured JSON error responses without leaking stack traces in production.

### NFR-4: Usability & Responsiveness
- Responsive Tailwind CSS UI supporting desktop (`1280px+`), tablet (`768px`), and mobile (`375px`) viewports.
- Clean cybersecurity visual hierarchy with accessible contrast, clear risk badges, loading states, and empty/error states.

### NFR-5: Portability & Deployment
- Container/cloud-ready configuration for **Render** (FastAPI + PostgreSQL) and **Vercel** (React/Vite static SPA).
- Reproducible Python dependency pinning (`requirements.txt`) and Node lockfile (`package-lock.json`), plus documented `.env.example` templates.
