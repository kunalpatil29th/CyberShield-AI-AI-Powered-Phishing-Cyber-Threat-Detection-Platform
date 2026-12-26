# CyberShield AI — Final B.Tech AIML Minor Project Report

**Project Title:** CyberShield AI — AI-Powered Phishing & Cyber Threat Detection Platform  
**Domain:** Artificial Intelligence, Machine Learning, Explainable AI (XAI) & Cybersecurity  
**Tech Stack:** React, Vite, Tailwind CSS, Recharts, FastAPI, SQLAlchemy, Alembic, PostgreSQL, Scikit-learn, XGBoost, TF-IDF, SHAP, JWT, bcrypt  
**Live Frontend URL:** `https://cybershield-ai-ai-powered-phishing.vercel.app/`  
**Repository:** `https://github.com/kunalpatil29th/CyberShield-AI-AI-Powered-Phishing-Cyber-Threat-Detection-Platform`

> **Academic Integrity Notice:** All dataset counts, ML evaluation metrics, test results, and security checks in this report are taken verbatim from executed project artifacts and test runs. No metrics, citations, or screenshots have been fabricated.

---

## 1. Project Abstract

Phishing attacks remain one of the most prevalent initial-access vectors in cybercrime, exploiting deceptive URLs and social-engineering emails to steal credentials and financial data. Traditional signature- and blacklist-based defenses fail against newly registered domains and zero-day phishing campaigns. **CyberShield AI** is a full-stack, static-analysis threat detection platform that classifies both URLs and plain-text emails without ever visiting, rendering, or executing submitted content.

For **URL detection**, CyberShield AI extracts `25` lexical and structural features from raw URLs and compares tuned **XGBoost** (`XGBClassifier`) and **Random Forest** (`RandomForestClassifier`) models trained on `11,429` cleaned, hostname-disjoint URLs from the Mendeley Web Page Phishing Detection Dataset (`DOI: 10.17632/c2gw7fy2j4.3`). The validation-selected XGBoost model achieves **`86.39%` validation accuracy (`0.8543` F1)** and **`84.25%` held-out test accuracy (`0.9227` ROC-AUC, `0.9314` PR-AUC, `0.0310` ECE)** on completely unseen hostnames. To support analyst trust, **SHAP (TreeExplainer)** produces additive positive/negative feature attributions alongside plain-English explanations and an explicit non-proof disclaimer.

For **email detection**, a **TF-IDF (`3,000` n-gram features) + `12` scaled structural indicators** pipeline trained on `17,414` deduplicated emails (`zefang-liu/phishing-email-dataset`) selects **Logistic Regression**, achieving **`97.70%` test accuracy (`0.9692` F1, `0.9962` ROC-AUC)**. The platform is delivered as a responsive React + Vite + Tailwind CSS dashboard backed by a FastAPI + SQLAlchemy + PostgreSQL API featuring bcrypt password hashing, JWT authentication, strict per-user record isolation, sliding-window rate limiting, Recharts live analytics, paginated scan history, and production deployment configs for Render and Vercel.

---

## 2. Formal Problem Statement

Conventional phishing defenses rely primarily on reactive URL blocklists and static email-gateway rules, leaving users vulnerable to short-lived, spoofed, and zero-day phishing links and messages. Furthermore, inspecting suspicious URLs dynamically introduces security risks (malware download, drive-by exploits, or victim IP leakage), while black-box ML classifiers provide risk scores without explaining *why* an item was flagged. Therefore, there is a need for an end-to-end, safe, **static-analysis** phishing detection platform that combines calibrated machine learning models for both URLs and emails, provides **human-readable explainability (SHAP)**, enforces **user-isolated persistence and security controls**, and delivers **real-time threat analytics** through an accessible web console.

---

## 3. Project Objectives

1. Engineer a **zero-execution static URL feature extractor** (`25` lexical/structural features) and plain-text **email NLP pipeline** (`3,000` TF-IDF n-grams + `12` structural indicators).
2. Train, tune, and compare **Random Forest** and **XGBoost** classifiers using leakage-free hostname-grouped splits, plus **Logistic Regression** / XGBoost / RF for email classification.
3. Evaluate models thoroughly using Accuracy, Precision, Recall, F1-Score, ROC-AUC, PR-AUC, FPR, FNR, Confusion Matrices, and probability calibration (Brier Score, Log Loss, ECE).
4. Integrate **SHAP Explainable AI** to surface positive/negative feature contributions and user-readable summaries for URL predictions.
5. Build a modular **FastAPI + PostgreSQL + Alembic** backend with bcrypt/JWT authentication, RBAC, sliding-window rate limiting, and strict per-user scan ownership.
6. Deliver a responsive **React + Vite + Tailwind CSS + Recharts** SaaS console with live URL/Email scanners, scan history (search, risk/date/vector filters, pagination), scan detail view, and real-time analytics.
7. Validate quality through comprehensive automated backend (**Pytest**) and frontend (**Vitest**) test suites and prepare production configs for **Render** and **Vercel**.

---

## 4. Existing System

| Limitation | Description |
| :--- | :--- |
| **Reactive Blocklists** | Services like static deny-lists cannot catch newly registered phishing domains until after victims report them. |
| **Unsafe Dynamic Inspection** | Fetching submitted URLs or opening email attachments risks triggering payloads, tracking pixels, or SSRF attacks. |
| **Opaque Black-Box Scores** | Many ML demos output only a binary label (`0`/`1`) without calibrated probabilities or feature-level explanations. |
| **Data Leakage in Academic Models** | Splitting URLs randomly puts the same hostname in both train and test sets, artificially inflating reported accuracy. |
| **Single-Vector Tools** | Existing mini-projects typically handle either URLs or emails in isolation, lacking unified auth, history, and analytics. |

---

## 5. Proposed System

CyberShield AI addresses these gaps through:
- **Dual-Vector Static Analysis:** Inspects both URLs and plain-text emails purely as strings with zero outbound network requests, HTML rendering, or attachment execution.
- **Leakage-Free ML Pipeline:** Uses `StratifiedGroupKFold` grouped by hostname for URLs (zero hostname overlap between Train/Val/Test) and deduplicates normalized email text before splitting.
- **Model Transparency:** Shows side-by-side **XGBoost vs. Random Forest** agreement on URL scans and **SHAP TreeExplainer** bar charts + plain-English risk drivers.
- **Production-Grade Security & Multi-User Persistence:** bcrypt password hashing, HS256 JWT tokens, production secret enforcement, per-IP sliding-window rate limiting (`429`), security headers, CORS restrictions, and user-scoped PostgreSQL history & analytics.

---

## 6. Literature Review (Real References)

1. **Hannousse, A., & Yahiouche, S. (2021).** *Towards benchmark datasets for machine learning based website phishing detection: An experimental study.* Engineering Applications of Artificial Intelligence, 104, 104347. DOI: `10.1016/j.engappai.2021.104347` (Dataset DOI: `10.17632/c2gw7fy2j4.3`). *(Primary URL dataset source; demonstrated value of lexical + structural features.)*
2. **Mohammad, R. M., Thabtah, F., & McCluskey, L. (2012/2014).** *Phishing Websites Dataset.* UCI Machine Learning Repository (ID 327). DOI: `10.24432/C51W2X`. *(Secondary benchmark dataset audited in Day 6; revealed 5,206 duplicate rows requiring deduplication.)*
3. **Breiman, L. (2001).** *Random Forests.* Machine Learning, 45(1), 5–32. DOI: `10.1023/A:1010933404324`. *(Theoretical foundation for the Random Forest baseline classifier.)*
4. **Chen, T., & Guestrin, C. (2016).** *XGBoost: A Scalable Tree Boosting System.* Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining, pp. 785–794. DOI: `10.1145/2939672.2939785`. *(Foundation for the selected gradient-boosted URL classifier.)*
5. **Lundberg, S. M., & Lee, S.-I. (2017).** *A Unified Approach to Interpreting Model Predictions.* Advances in Neural Information Processing Systems (NeurIPS 30), pp. 4765–4774. *(Foundation for SHAP additive feature attributions.)*
6. **Lundberg, S. M., Erion, G., Chen, H., et al. (2020).** *From local explanations to global understanding with explainable AI for trees.* Nature Machine Intelligence, 2, 56–67. DOI: `10.1038/s42256-019-0138-9`. *(TreeExplainer algorithm powering fast exact SHAP values for XGBoost/Random Forest.)*

---

## 7. System Architecture

```mermaid
flowchart LR
    U["User / Analyst Browser"] --> FE["React + Vite + Tailwind Frontend (Vercel)"]
    FE -->|"HTTPS REST + Bearer JWT"| MW["FastAPI Middleware (CORS, Rate Limit, Security Headers)"]
    MW --> AUTH["Auth & RBAC Router (/api/v1/auth, /users)"]
    MW --> SCAN["Scan & XAI Router (/api/scan/url, /email, /explain)"]
    MW --> HIST["History Router (/api/history, /urls, /emails)"]
    MW --> AN["Analytics Router (/api/analytics/overview)"]
    SCAN --> ML["Static ML Engine (XGBoost, RF, TF-IDF + LR, SHAP)"]
    AUTH --> DB["SQLAlchemy ORM + Alembic -> PostgreSQL (Render)"]
    SCAN --> DB
    HIST --> DB
    AN --> DB
```

---

## 8. Data Flow Diagrams (DFD)

### 8.1 Context Diagram (Level 0 DFD)

```mermaid
flowchart LR
    USER["Authenticated User / Analyst"] -->|"Credentials, URL String, Plain-Text Email, Filters"| SYS["CyberShield AI Platform"]
    SYS -->|"JWT Token, Risk Score, RF/XGB Comparison, SHAP Explanations, History & Analytics"| USER
```

### 8.2 Level 1 DFD

```mermaid
flowchart TD
    U["User"] -->|"1. Register / Login"| P1["Process 1: Authentication (bcrypt + JWT)"]
    P1 -->|"Store / Verify User"| DS1[("users")]
    U -->|"2. Submit URL"| P2["Process 2: Static URL Extraction & ML/SHAP"]
    P2 -->|"Persist Scan & SHAP"| DS2[("url_scans, scan_results, scan_history")]
    U -->|"3. Submit Email"| P3["Process 3: Text Cleaning, TF-IDF & LR Classification"]
    P3 -->|"Persist Scan"| DS3[("email_scans, scan_results, scan_history")]
    U -->|"4. Query History / Analytics"| P4["Process 4: User-Scoped History & Analytics Engine"]
    DS2 --> P4
    DS3 --> P4
    P4 -->|"Paginated Results, Charts & Trends"| U
```

---

## 9. UML Diagrams

### 9.1 Sequence Diagram — Static URL Scan with SHAP

```mermaid
sequenceDiagram
    participant FE as React Frontend (UrlScannerPage)
    participant API as FastAPI (/api/scan/url)
    participant ML as URLModelService (XGB + RF + SHAP)
    participant DB as PostgreSQL (SQLAlchemy)

    FE->>API: POST /api/scan/url { url } + Bearer JWT
    API->>API: Validate JWT & Pydantic URL schema (http/https only)
    API->>ML: Extract 25 static features (no network call)
    ML-->>API: XGBoost & RF probabilities + TreeExplainer SHAP values
    API->>DB: Insert URLScan, ScanResult, ScanHistory
    DB-->>API: Persisted IDs & timestamps
    API-->>FE: 201 Created URLScanResponse
    FE->>FE: Render RiskPredictionCard, ModelComparisonPanel, ShapExplanationPanel
```

### 9.2 Class Diagram (Core Backend Entities & Services)

```mermaid
classDiagram
    class User {
      +str id
      +str full_name
      +str email
      +str hashed_password
      +str role
      +bool is_active
    }
    class URLScan {
      +str id
      +str user_id
      +str submitted_url
      +str url_hash
      +str normalized_host
      +dict extracted_features
    }
    class EmailScan {
      +str id
      +str user_id
      +str subject
      +str sender_address
      +str body_preview
      +str content_hash
      +dict extracted_features
    }
    class ScanResult {
      +str id
      +str scan_type
      +str verdict
      +float risk_score
      +str rf_prediction
      +str xgb_prediction
      +bool models_agree
      +dict shap_explanation
    }
    class ScanHistory {
      +str id
      +str user_id
      +str scan_result_id
      +str target_preview
      +str verdict
      +float risk_score
      +bool is_archived
    }
    User "1" --> "*" URLScan
    User "1" --> "*" EmailScan
    User "1" --> "*" ScanHistory
    URLScan "1" --> "0..1" ScanResult
    EmailScan "1" --> "0..1" ScanResult
    ScanResult "1" --> "*" ScanHistory
```

---

## 10. Database ER Diagram

```mermaid
erDiagram
    USERS ||--o{ URL_SCANS : submits
    USERS ||--o{ EMAIL_SCANS : submits
    USERS ||--o{ SCAN_RESULTS : owns
    USERS ||--o{ SCAN_HISTORY : views
    USERS ||--o{ SECURITY_REPORTS : generates
    URL_SCANS ||--o| SCAN_RESULTS : produces
    EMAIL_SCANS ||--o| SCAN_RESULTS : produces
    SCAN_RESULTS ||--o{ SCAN_HISTORY : logs
    SCAN_RESULTS ||--o{ SECURITY_REPORTS : summarizes
```

*Matches all 6 ORM models in `backend/app/db/models.py` (`User`, `URLScan`, `EmailScan`, `ScanResult`, `ScanHistory`, `SecurityReport`) with `CheckConstraint` ensuring each `ScanResult` references either a `URLScan` or an `EmailScan`.*

---

## 11. ML Methodology

1. **Data Ingestion & Cleaning:** Deduplication of exact rows/URLs, sentinel imputation (`domain_age`, `domain_registration_length`), dropping zero-variance columns, HTML stripping for emails.
2. **Feature Engineering:**
   - **URL (`25` features, `backend/ml/url_features.py`):** URL/domain length, dot/hyphen/digit counts & ratios, HTTPS indicator, IP host indicator, subdomain count, suspicious character & keyword counts, URL shortener indicator, special character patterns.
   - **Email (`3,012` features, `backend/ml/email_features.py`):** `TfidfVectorizer(max_features=3000, ngram_range=(1, 2), min_df=2, sublinear_tf=True, stop_words="english")` + `12` `MaxAbsScaler`-scaled structural features.
3. **Leakage-Free Splitting:** `StratifiedGroupKFold(n_splits=5)` grouped by hostname for URLs (`0` overlap); stratified `70/15/15` split on deduplicated normalized emails.
4. **Hyperparameter Tuning & Model Selection:** Validation F1-score governs model selection without peeking at the untouched test split.
5. **Explainable AI:** Exact `shap.TreeExplainer` attributions computed on the selected `XGBClassifier`, returned as log-odds contributions with plain-English explanations and a non-proof disclaimer.
6. **Risk Categorization Thresholds:** `phishing` / `High Risk` (`>= 0.70`), `suspicious` / `Medium Risk` (`0.40–0.69`), `legitimate` / `Low Risk` (`< 0.40`).

---

## 12. Dataset Documentation (Actual Verified Counts)

| Dataset | Source / License | Raw Rows | Cleaned Rows | Class Distribution |
| :--- | :--- | :---: | :---: | :--- |
| **Primary URL Dataset** | Hannousse & Yahiouche (2021), Mendeley `10.17632/c2gw7fy2j4.3` (**CC BY 4.0**) | `11,430` | `11,429` (`8,241` unique hosts) | Legitimate: `5,715` (`50.0%`), Phishing: `5,714` (`50.0%`) |
| **Secondary URL Benchmark** | UCI Phishing Websites ID `327` (`10.24432/C51W2X`, **CC BY 4.0**) | `11,055` | `5,849` (`5,206` dupes removed) | Phishing: `3,019` (`51.62%`), Legitimate: `2,830` (`48.38%`) |
| **Email Dataset** | `zefang-liu/phishing-email-dataset` (**LGPL-3.0**) | `18,650` | `17,414` | Legitimate: `10,959` (`62.93%`), Phishing: `6,455` (`37.07%`) |

---

## 13. Model Comparison & 14. Actual Evaluation Results

### 13.1 Phishing URL Models — Held-Out Test Split (`n = 2,279`, `host_overlap = 0`)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | Confusion Matrix `[[TN, FP], [FN, TP]]` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **XGBoost (`XGBClassifier`)** *(Selected on Val F1 `0.8543`)* | `84.25%` | **`85.64%`** | `82.25%` | `83.91%` | **`0.9227`** | `[[984, 157], [202, 936]]` |
| **Random Forest (`RandomForestClassifier`)** | **`84.42%`** | `84.86%` | **`83.74%`** | **`84.30%`** | `0.9226` | `[[971, 170], [185, 953]]` |

- **XGBoost Additional Test Metrics:** PR-AUC = **`0.9314`**, FPR = **`13.76%`**, FNR = **`17.75%`**, Brier Score = **`0.1111`**, Log Loss = **`0.3561`**, ECE (10 bins) = **`0.0310`**.
- **Generated Evaluation Curves:** `backend/ml/reports/figures/url_roc_curve.png`, `url_pr_curve.png`, `url_calibration_curve.png`.

### 13.2 Phishing Email Models — Held-Out Test Split (`n = 2,613`)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | FNR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`LogisticRegression`** *(Selected)* | **`97.70%`** | **`96.42%`** | `97.42%` | **`96.92%`** | **`0.9962`** | **`2.13%`** | `2.58%` |
| `XGBClassifier` | `96.36%` | `92.68%` | **`97.94%`** | `95.23%` | `0.9947` | `4.56%` | **`2.06%`** |
| `RandomForestClassifier` | `95.87%` | `91.76%` | `97.63%` | `94.60%` | `0.9940` | `5.17%` | `2.37%` |

---

## 15. Application Screenshots Checklist

> **Note:** No fabricated screenshots are included. Capture live screenshots from your deployed frontend (`https://cybershield-ai-ai-powered-phishing.vercel.app/`) and insert them into the final DOCX/PDF submission for these 7 views:
1. Login & Registration Console
2. Live Security Analytics Dashboard (KPI cards, Daily Scan Trends, Risk & Vector Distribution)
3. Static URL Scanner Result (XGBoost vs. Random Forest comparison + Risk Score)
4. SHAP Explainable AI Attribution Chart & Plain-English Summary
5. Plain-Text Email Scanner Result & Structural Features Grid
6. User-Scoped Scan History Table (with search, risk, date, and vector filters)
7. Persisted Scan Detail Page & Settings / Profile View

---

## 16. Testing & Security Report Summary

- **Backend Automated Tests (`pytest`):** **90 passed** in `46.90s` (`0` failed, `0` skipped) — covers auth/RBAC, database & Alembic migrations, dataset cleaning, URL/email feature extraction, RF/XGBoost/LR training, SHAP additivity, scan history isolation, live analytics aggregation, and security hardening.
- **Frontend Automated Tests (`vitest`):** **4 test files, 14 tests passed** (`App.test.jsx`, `Scanners.test.jsx`, `History.test.jsx`, `Dashboard.test.jsx`).
- **Production Build (`vite build`):** Passed cleanly with `VITE_API_BASE_URL` configured.
- **Live End-to-End Integration Check:** Verified registration (`201`), duplicate email (`409`), login (`200`), JWT protection (`401`), URL + RF/XGB + SHAP scan (`201`/`200`), email scan (`201`), cross-user isolation (`403`), missing ID (`404`), malformed URL (`422`), and analytics aggregation (`200`).
- **Security Hardening:** Sliding-window per-IP rate limiting (`429` + `Retry-After`), production JWT secret enforcement (≥ 32 chars, non-placeholder), security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), strict CORS, SQLAlchemy parameterized queries, and zero outbound socket calls during static URL scans.

---

## 17. Future Scope

- Integrate optional passive **WHOIS / DNS / SPF / DKIM / DMARC** metadata lookups without fetching page bodies.
- Extend **SHAP / LIME** token-level explanations to the plain-text email classifier.
- Add **exportable PDF/CSV security reports** and **Admin monitoring views**.
- Add **browser extension integration** for real-time link warnings before users click.
- Explore multilingual transformer fine-tuning (e.g., DistilBERT/XLM-R) for non-English phishing and Business Email Compromise (BEC) detection.

---

## 18. Conclusion

CyberShield AI demonstrates a complete, secure, and explainable approach to phishing URL and email detection tailored as a B.Tech AIML minor project. By combining leakage-free machine learning (`XGBoost`, `Random Forest`, `TF-IDF + Logistic Regression`), exact `SHAP TreeExplainer` interpretability, strict static-analysis safety boundaries, user-isolated PostgreSQL persistence, live Recharts analytics, automated testing (`90` backend + `14` frontend tests), and Render/Vercel deployment readiness, the platform bridges academic ML rigor with real-world software engineering practice.
