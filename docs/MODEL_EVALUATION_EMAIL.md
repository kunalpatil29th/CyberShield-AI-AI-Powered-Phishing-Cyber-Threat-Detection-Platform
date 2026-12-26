# CyberShield AI — Phishing Email NLP Model Evaluation & Limitations

**Phase:** Day 12 — Email Phishing Classification (`TF-IDF` + Structural Indicators)  
**Feature Module:** [email_features.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/email_features.py)  
**Training Script:** [train_email_model.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/train_email_model.py)  
**Metrics Artifact:** [email_model_metrics.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/email_model_metrics.json)

---

## 1. Dataset Source, Licensing & Cleaning Audit

- **Dataset:** `zefang-liu/phishing-email-dataset` (mirror of Kaggle *Phishing Email Detection* by Cyber Cop)
- **License:** **GNU Lesser General Public License v3.0 (LGPL-3.0)**
- **Raw Dataset:** `18,650` rows × `3` columns (`Email Text`, `Email Type`)
  - `Safe Email`: `11,322`
  - `Phishing Email`: `7,328`
  - Null `Email Text` rows: `16`
- **Cleaning & Deduplication (`clean_email_dataset`):**
  - Stripped HTML tags/script/style blocks safely as plain text (`html.unescape` + regex, zero rendering/execution).
  - Dropped `557` null/empty/`"empty"`/`<10`-char entries.
  - Normalized URLs to `url_token` and email addresses to `email_token` for TF-IDF generalization.
  - Removed `679` duplicate normalized texts (`0` conflicting-label texts).
- **Cleaned Dataset (`phishing_emails_cleaned.csv`):** **`17,414` unique emails**
  - `legitimate` (`label = 0`): `10,959` (`62.93%`)
  - `phishing` (`label = 1`): `6,455` (`37.07%`)

---

## 2. Feature Engineering & Leak-Free Split

- **Split Strategy:** Stratified `70 / 15 / 15` on deduplicated normalized emails (`RANDOM_SEED = 42`)
  - **Train:** `12,189` · **Validation:** `2,612` · **Test:** `2,613`
  - Training imbalance handled via `class_weight="balanced"` (LR/RF) and `scale_pos_weight=1.697875` (XGBoost).
- **Features (`3,012` total):**
  - `TfidfVectorizer(max_features=3000, ngram_range=(1, 2), min_df=2, sublinear_tf=True, stop_words="english")` (`3,000` n-gram features)
  - `12` scaled static structural indicators (`EMAIL_STRUCTURAL_FEATURE_NAMES`: `char_count`, `word_count`, `uppercase_ratio`, `digit_count`, `exclamation_count`, `question_count`, `currency_symbol_count`, `embedded_url_count`, `has_ip_url`, `urgency_keyword_count`, `credential_keyword_count`, `financial_keyword_count`) scaled with `MaxAbsScaler` fit strictly on Train.

---

## 3. Model Comparison & Held-Out Test Results (`n = 2,613`)

Model selection was governed by **Validation F1-Score** (`LogisticRegression` achieved `0.971838` validation F1 vs `0.958017` XGBoost and `0.949850` Random Forest).

| Model (Test Split `n = 2,613`) | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | FNR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`LogisticRegression`** *(Selected)* | **`0.977038`** | **`0.964249`** | `0.974200` | **`0.969199`** | **`0.996241`** | **`2.13%`** | `2.58%` |
| `XGBClassifier` | `0.963643` | `0.926758` | **`0.979360`** | `0.952333` | `0.994704` | `4.56%` | **`2.06%`** |
| `RandomForestClassifier` | `0.958668` | `0.917556` | `0.976264` | `0.946000` | `0.993974` | `5.17%` | `2.37%` |

### Selected Model Confusion Matrix (`LogisticRegression` on Test Split)
- `TN = 1,609`, `FP = 35`, `FN = 25`, `TP = 944`

### Saved Artifacts
- Classifier: `backend/ml/artifacts/email_selected_model.joblib` (`23,807` bytes)
- TF-IDF Vectorizer: `backend/ml/artifacts/email_tfidf_vectorizer.joblib` (`37,622` bytes)
- Structural Scaler: `backend/ml/artifacts/email_structural_scaler.joblib`
- Config: [email_feature_config.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI – AI-Powered Phishing & Cyber Threat Detection Platform/backend/ml/artifacts/email_feature_config.json)

---

## 4. Documented Model Limitations

1. **Corpus Composition (Spam vs. Targeted Spear-Phishing):** Inspection of `zefang-liu/phishing-email-dataset` shows that its `Phishing Email` class mixes credential-harvesting phishing with generic spam/fraud messages (e.g., lottery, adult, and marketing spam), while `Safe Email` draws heavily from older mailing-list/Enron-style corpora. Consequently, modern conversational BEC (Business Email Compromise) or clean-worded spear-phishing without classic spam keywords may evade detection.
2. **Plain-Text Only (No Attachment or Link Execution):** By strict security design, CyberShield AI analyzes plain text only; it does not parse PDF/Office/ZIP attachments, render external tracking pixels, or follow embedded links.
3. **No Cryptographic Email Authentication Headers:** The classifier does not verify SMTP `SPF`, `DKIM`, `DMARC`, or `Return-Path` alignment, meaning a spoofed display name with benign-sounding body text will receive a lower text risk score.
4. **English Language & Vocabulary Cap:** `TfidfVectorizer` uses English stop words and a `3,000`-term vocabulary; non-English phishing emails or novel slang/homoglyphs outside the fitted vocabulary are underrepresented.
5. **Probabilistic Decision-Support Only:** Predictions do not guarantee detection and should complement mail-gateway authentication and user verification.
