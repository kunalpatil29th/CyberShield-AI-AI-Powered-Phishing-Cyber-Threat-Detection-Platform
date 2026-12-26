# CyberShield AI — 20-Day Project Plan & Feasibility Review

**Role:** Senior Software Architect  
**Target:** B.Tech AIML Minor Project (20 Days)  
**Deliverable Philosophy:** Daily incremental vertical slices, verified with automated tests at every step.

---

## 1. 20-Day Execution Roadmap

### Phase 1: Foundation, Architecture & Persistence (Days 1–4)
- **Day 1 — Architecture & Specification (Current):** Problem statement, requirements, system architecture, database schema, REST API design, deployment blueprint, and 20-day plan.
- **Day 2 — Project Scaffolding & Tooling:** Initialize `backend/` (FastAPI, SQLAlchemy, Pytest) and `frontend/` (React, Vite, Tailwind CSS, Vitest), configure `.env.example`, `.gitignore`, health endpoint, and `README.md`.
- **Day 3 — Database Models & Migrations:** Implement PostgreSQL SQLAlchemy ORM entities (`users`, `scan_records`, `model_metadata`, `security_reports`, `audit_logs`), Alembic migrations, and schema validation tests.
- **Day 4 — Authentication & RBAC:** Implement `bcrypt` password hashing, JWT issuance/verification, `/auth/register`, `/auth/login`, `/auth/me`, user profile routes, role dependencies, and Pytest auth suite.

### Phase 2: Data, Feature Engineering & Real ML Pipeline (Days 5–10)
- **Day 5 — Dataset Curation & Exploratory Analysis:** Acquire and document real public URL and Email phishing datasets, verify licenses/provenance, clean/deduplicate records, and record class distributions.
- **Day 6 — Static URL Feature Extractor:** Build pure-static lexical, structural, entropy, and obfuscation feature extractor (`url_features.py`) with strict safety checks and comprehensive unit tests.
- **Day 7 — Static Email NLP & Structural Extractor:** Build safe HTML-stripping cleaner, structural threat indicator extractor, and TF-IDF pipeline (`email_features.py`) with unit tests.
- **Day 8 — URL ML Training & Evaluation:** Train `Random Forest` and `XGBoost` on URL features using stratified splits, compute genuine metrics (Accuracy, Precision, Recall, F1, ROC-AUC, confusion matrix), save artifacts & `url_metrics.json`.
- **Day 9 — Email ML Training & Evaluation:** Train `Random Forest` and `XGBoost` on TF-IDF + structural email features, compute genuine evaluation metrics, save artifacts & `email_metrics.json`.
- **Day 10 — Explainable AI (SHAP) Integration:** Implement `SHAP TreeExplainer` pipeline (`explainer.py`) returning top human-readable feature/token contributions for both URL and Email models; verify latency and test attribution outputs.

### Phase 3: Backend Core Services & APIs (Days 11–13)
- **Day 11 — Scan Inference APIs:** Implement `model_registry.py`, `predictor.py`, `POST /scans/url`, and `POST /scans/email` persisting dual-model results and SHAP payloads in PostgreSQL + integration tests.
- **Day 12 — History, Analytics & Reports APIs:** Implement `/scans` history/filters, `/analytics/*` aggregations, `/models/metrics`, and `/reports` creation + JSON/CSV export + tests.
- **Day 13 — Admin & Audit APIs:** Implement `/admin/*` endpoints, audit logging hooks, self-lockout guards, and RBAC integration tests.

### Phase 4: Frontend Application (Days 14–18)
- **Day 14 — Frontend Core, Routing & Auth UI:** Build responsive cybersecurity AppShell, Axios client, AuthContext, Login, and Registration pages.
- **Day 15 — Dashboard & Threat Analytics UI:** Build SOC-style Overview Dashboard with KPI cards and Recharts threat trend & distribution charts.
- **Day 16 — URL & Email Scanner Pages:** Build interactive scanners with validation, RF vs. XGBoost side-by-side comparison cards, and SHAP feature contribution charts.
- **Day 17 — Scan History, Reports & Profile UI:** Build searchable/filterable scan history table, scan detail modal with SHAP view, Security Reports generator/exporter, and User Profile page.
- **Day 18 — Admin Console & Model Performance UI:** Build Admin oversight panel (users, global scans, audit logs) and Model Insights page displaying real training evaluation metrics.

### Phase 5: Hardening, Testing & Deployment (Days 19–20)
- **Day 19 — End-to-End Verification & Security Hardening:** Run full Pytest suite, frontend component tests, input fuzz/boundary checks, rate-limiting/CORS verification, and responsive UI audit.
- **Day 20 — Cloud Deployment & Final Documentation:** Configure Render (FastAPI + PostgreSQL) and Vercel (React SPA), run smoke tests against production URLs, finalize `README.md` and project viva/demo documentation.

---

## 2. Feasibility Review (20-Day B.Tech AIML Minor Project)

### Why This Scope Is Feasible in 20 Days
1. **Clean Decoupling of Training & Serving:** Training ML models offline in reproducible Python scripts (`ml_pipeline/`) and loading serialized `.joblib`/`.json` artifacts in FastAPI keeps inference fast and avoids complex MLOps orchestration (no Kubeflow/MLflow server needed).
2. **Tabular + TF-IDF Tree Models:** `Random Forest` and `XGBoost` train in seconds to a few minutes on standard CPU hardware, require minimal hyperparameter tuning to achieve strong baselines, and pair natively with `shap.TreeExplainer` (orders of magnitude faster than KernelSHAP).
3. **Static Analysis Only:** Explicitly excluding live URL sandboxing, headless Chromium crawling, and binary attachment detonation eliminates severe security risks and infrastructure complexity while still delivering rich cybersecurity value.
4. **Managed PaaS Hosting:** **Render** (managed PostgreSQL + Python web service) and **Vercel** (zero-config Vite SPA) remove DevOps overhead so effort stays focused on ML engineering, backend reliability, and UI quality.

### Key Risks & Mitigations
| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| **Memory Limits on Render Free/Starter Tier** | SHAP + TF-IDF + two RF/XGBoost model pairs can exceed 512 MB RAM if trees/vocab are oversized. | Cap TF-IDF vocabulary (`max_features=3000`), tune RF `n_estimators` (e.g., 100–150) and `max_depth`, and benchmark memory footprint during Days 8–11. |
| **SHAP Latency on High-Dimensional Email Vectors** | Computing exact SHAP on wide sparse matrices per request can slow down APIs. | Use `TreeExplainer` with `feature_perturbation="tree_path_dependent"` directly on dense/CSR row inputs; verify `< 1s` latency in Day 10 benchmarks. |
| **Dataset Bias or Leakage** | Overlapping domains/duplicates across train/test splits inflate accuracy artificially. | Deduplicate by normalized domain/URL and email body hash *before* splitting; document exact dataset citations and real metrics. |
| **Scope Creep** | Adding real-time email servers or PDF rendering delays core deliverables. | Stick strictly to JSON/CSV + browser print-ready security reports and static text/URL submission. |

### Verdict
**Feasible and well-scoped.** Each day delivers a concrete, testable milestone, leaving Days 19–20 dedicated to integration testing, security verification, and cloud deployment.
