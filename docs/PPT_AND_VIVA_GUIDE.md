# CyberShield AI — PPT Outline & 30 Technical Viva Questions

---

## Part A: PPT Presentation Content (14-Slide Deck)

### Slide 1 — Title Slide
- **Title:** CyberShield AI — AI-Powered Phishing & Cyber Threat Detection Platform
- **Subtitle:** B.Tech AIML Minor Project
- **Highlights:** Dual-Vector Static Analysis (URL + Email) · XGBoost · Random Forest · TF-IDF · SHAP XAI · React + FastAPI + PostgreSQL

### Slide 2 — Problem Statement & Motivation
- Phishing causes credential theft & financial loss via deceptive URLs and emails.
- Static blocklists miss zero-day phishing; dynamic URL fetching risks malware execution.
- Black-box ML lacks transparency — analysts need calibrated scores and explanations.

### Slide 3 — Project Objectives
- Zero-execution static feature extraction for URLs and plain-text emails.
- Leakage-free ML comparison (Random Forest vs. XGBoost; TF-IDF + LR/XGB/RF).
- Explainable AI with SHAP TreeExplainer + full-stack SaaS web platform.

### Slide 4 — System Architecture
- **Frontend:** React, Vite, Tailwind CSS, Axios, Recharts (Vercel).
- **Backend:** FastAPI, SQLAlchemy, Alembic, Rate Limiting, JWT/bcrypt (Render).
- **Database:** PostgreSQL (`6` normalized ORM tables).
- **ML/XAI:** Scikit-learn, XGBoost, Pandas, NumPy, SHAP.

### Slide 5 — Datasets & Data Quality Audit
- **Primary URLs:** Mendeley (`11,429` cleaned URLs, `8,241` unique hosts, `50/50` balanced, CC BY 4.0).
- **Secondary Benchmark:** UCI 327 (`11,055` raw → `5,849` after removing `5,206` duplicates!).
- **Emails:** `zefang-liu/phishing-email-dataset` (`17,414` cleaned emails, LGPL-3.0).

### Slide 6 — Feature Engineering
- **URL (`25` static features):** lengths, dots, hyphens, digits, HTTPS flag, IP flag, subdomains, suspicious keywords, shorteners.
- **Email (`3,012` features):** `3,000` TF-IDF n-grams `(1,2)` + `12` scaled structural indicators.
- Zero external network calls or HTML/attachment execution.

### Slide 7 — URL Model Comparison (Held-Out Unseen Hosts, `n = 2,279`)
- **XGBoost (Selected):** `84.25%` Accuracy, **`85.64%` Precision**, `82.25%` Recall, `83.91%` F1, **`0.9227` ROC-AUC**.
- **Random Forest:** `84.42%` Accuracy, `84.86%` Precision, **`83.74%` Recall**, `84.30%` F1, `0.9226` ROC-AUC.
- `StratifiedGroupKFold` ensured `0` hostname overlap across Train/Val/Test.

### Slide 8 — Calibration & Threshold Analysis
- **XGBoost Test Metrics:** PR-AUC `0.9314`, Brier `0.1111`, ECE `0.0310` (`~3.1%`).
- Risk bands: `< 0.40` Low Risk · `0.40–0.69` Suspicious · `>= 0.70` High Risk (Phishing).
- *(Insert `url_roc_curve.png`, `url_pr_curve.png`, `url_calibration_curve.png` here.)*

### Slide 9 — Email NLP Classification (`n = 2,613`)
- **Logistic Regression (Selected):** **`97.70%` Accuracy**, **`96.92%` F1**, **`0.9962` ROC-AUC**, `2.13%` FPR.
- Outperformed XGBoost (`95.23%` F1) and Random Forest (`94.60%` F1) on validation & test F1.

### Slide 10 — Explainable AI (SHAP TreeExplainer)
- Additive positive (`+SHAP`, raises risk) and negative (`-SHAP`, lowers risk) feature attributions.
- Plain-English explanation summary + interactive Recharts horizontal bar chart.
- Includes explicit disclaimer: feature importance is probabilistic, not independent proof.

### Slide 11 — Key Application Features
- JWT Auth & Protected Routes · Live URL & Email Scanners · Model Comparison Panel · Scan History (search, risk/date/vector filters, pagination) · Scan Detail View · Live Recharts Analytics Dashboard.

### Slide 12 — Security & Testing Results
- Rate limiting (`429` + `Retry-After`), production JWT secret enforcement, security headers, CORS, SQLi prevention, zero outbound sockets during URL scans.
- **Backend Pytest:** `90 passed` · **Frontend Vitest:** `14 passed` · **Vite production build:** passed.

### Slide 13 — Limitations & Future Scope
- Current email model analyzes plain text only (no attachments or SPF/DKIM/DMARC headers).
- Future: passive DNS/WHOIS metadata, email token-level SHAP, PDF/CSV report export, browser extension.

### Slide 14 — Conclusion & Live Demo
- Production-ready, explainable, safe static-analysis phishing detection platform.
- Live Frontend: `https://cybershield-ai-ai-powered-phishing.vercel.app/`

---

## Part B: 30 Technical Viva Questions & Answers

1. **What is the core objective of CyberShield AI?**  
   To detect phishing URLs and plain-text emails safely using static machine learning analysis, provide SHAP explainability, persist user-isolated scan history, and display real-time threat analytics.

2. **Why do you use static analysis instead of visiting submitted URLs?**  
   Visiting suspicious URLs exposes the server to drive-by exploits, malware downloads, SSRF, and alerts attackers. Static lexical analysis evaluates only the URL string with zero outbound network requests.

3. **How did you prevent data leakage in the URL dataset split?**  
   By using nested `StratifiedGroupKFold` grouped by parsed hostname so that no hostname appears in more than one of Train (`7,453`), Validation (`1,697`), or Test (`2,279`).

4. **Why was UCI Phishing Websites (ID 327) deduplicated?**  
   It contained `5,206` exact duplicate rows (`47.1%` of `11,055` rows). Keeping duplicates leaks identical records into train and test splits and even flips the class balance.

5. **Which URL model was selected and why?**  
   `XGBClassifier` was selected because it achieved higher **Validation F1-score (`0.8543` vs. `0.8497`)**, higher validation accuracy (`86.39%`), and fewer false positives (`89` vs. `103`) than Random Forest, with a compact `~200 KB` artifact size.

6. **Why does Random Forest still run alongside XGBoost at inference time?**  
   To give analysts a side-by-side comparison and show whether both models agree or diverge, increasing transparency on borderline URLs.

7. **How many URL features are extracted, and how is training/inference parity guaranteed?**  
   `25` static features defined in `backend/ml/url_features.py` (`URL_FEATURE_NAMES`). Both training and FastAPI inference reuse the exact same extractor and feature order stored in `url_selected_model_config.json`.

8. **What do ROC-AUC (`0.9227`) and PR-AUC (`0.9314`) indicate?**  
   They measure how well XGBoost ranks phishing URLs above legitimate URLs across all thresholds, independent of a single cutoff.

9. **What is the difference between False Positive Rate (FPR) and False Negative Rate (FNR)?**  
   FPR (`13.76%` at `0.50`) is the share of legitimate URLs mistakenly flagged as phishing; FNR (`17.75%`) is the share of phishing URLs missed. At the `0.70` high-risk cutoff, FPR drops to `8.06%`.

10. **What does Expected Calibration Error (ECE = `0.0310`) mean?**  
    On average across 10 probability bins, the model's predicted phishing probability deviates from the actual observed phishing fraction by only `~3.1%`.

11. **Does HTTPS in a URL guarantee it is legitimate?**  
    No. In our cleaned primary dataset, **`33.3%` (`1,904` of `5,714`)** of phishing URLs used `https://`.

12. **How does the email phishing classifier work?**  
    It strips HTML safely as plain text, normalizes URLs/emails into tokens, extracts `3,000` TF-IDF `(1,2)` n-grams plus `12` `MaxAbsScaler`-scaled structural features, and classifies using `LogisticRegression`.

13. **Why did Logistic Regression beat XGBoost and Random Forest on email detection?**  
    High-dimensional sparse TF-IDF text vectors are often nearly linearly separable; regularized Logistic Regression excels here, achieving `97.70%` accuracy and `0.9962` ROC-AUC with `2.13%` FPR.

14. **What are the limitations of the email model?**  
    It evaluates plain text only (no attachments, no SMTP SPF/DKIM/DMARC verification), uses a `3,000`-term English vocabulary, and its training corpus mixes phishing with general spam.

15. **How does SHAP explain a single URL prediction?**  
    `shap.TreeExplainer` computes exact additive Shapley values in log-odds space showing how much each feature pushed the prediction up (`+SHAP`, higher risk) or down (`-SHAP`, lower risk) relative to the base value.

16. **Is a SHAP explanation proof that a URL is malicious?**  
    No. It only explains why the statistical model produced its risk score. Our UI and API explicitly display a non-proof disclaimer.

17. **What are the risk-band thresholds in CyberShield AI?**  
    `>= 0.70` → `phishing` (`High Risk`), `0.40–0.69` → `suspicious` (`Medium Risk`), `< 0.40` → `legitimate` (`Low Risk`).

18. **How are user passwords stored?**  
    Using **bcrypt** salted adaptive hashing (`hashed_password` in the `users` table). Plaintext passwords are never logged, stored, or returned.

19. **How does JWT authentication work between React and FastAPI?**  
    On login, FastAPI signs an HS256 JWT access token. React stores it and attaches `Authorization: Bearer <token>` via an Axios request interceptor; FastAPI validates it via `Depends(get_current_user)`.

20. **How do you guarantee a user can only access their own scan history?**  
    Every history and analytics query filters strictly by `ScanHistory.user_id == current_user.id`. Detail endpoints (`/api/scan/url/{id}`, `/api/scan/email/{id}`) verify ownership and return `403 Forbidden` for cross-user access.

21. **How is SQL injection prevented?**  
    Through SQLAlchemy ORM and parameterized query bindings (`select()`, `.where()`, `.ilike()`). We verified payloads like `' OR 1=1 --` and `; DROP TABLE users;--` return safely with zero leakage.

22. **How does rate limiting work in your backend?**  
    A thread-safe in-memory sliding-window middleware (`backend/app/core/rate_limit.py`) caps general API calls (`120/60s`) and auth endpoints (`20/60s`) per IP, returning `429 Too Many Requests` with `Retry-After`.

23. **How do you protect secrets in production?**  
    All secrets (`JWT_SECRET_KEY`, `DATABASE_URL`, `CORS_ORIGINS`) come from environment variables, `.env` files are gitignored, and a Pydantic `@model_validator` refuses weak/placeholder JWT secrets in `staging`/`production`.

24. **Why did you use Alembic alongside SQLAlchemy?**  
    Alembic provides versioned, repeatable database schema migrations (`alembic upgrade head`) for production PostgreSQL deployments on Render.

25. **Why does the database have a `CheckConstraint` on `scan_results`?**  
    `ck_scan_results_single_source` guarantees that every `ScanResult` row links to *either* one `URLScan` *or* one `EmailScan`, preventing orphaned or dual-linked results.

26. **How does the frontend avoid hardcoded localhost URLs in production?**  
    `frontend/src/api/client.js` reads `VITE_API_BASE_URL`, trims trailing slashes, and only defaults to `127.0.0.1:8000` in non-production dev mode (`!import.meta.env.PROD`).

27. **How are empty datasets handled on the Analytics Dashboard?**  
    `/api/analytics/overview` returns zero counts, an empty `recent_activity` list, and a continuous zero-filled `daily_trends` array; the React dashboard renders clean empty states and quick-start CTAs to scan a URL or email.

28. **How did you test that `/api/scan/url` never makes outbound network requests?**  
    In `test_security_hardening.py`, we monkeypatched `socket.create_connection` to raise an `AssertionError` and confirmed `POST /api/scan/url` still returned `201 Created`.

29. **What automated tests exist in this repository?**  
    `90` passing backend Pytest tests (unit, DB, auth, ML/SHAP, API, security) and `14` passing frontend Vitest tests across `4` files (`App`, `Scanners`, `History`, `Dashboard`).

30. **What security HTTP headers are configured?**  
    Both FastAPI (`main.py`) and Vercel (`frontend/vercel.json`) set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`, alongside explicit CORS origin allow-listing.
