# CyberShield AI — Random Forest Phishing URL Model Training Report

**Phase:** Day 8 — Random Forest URL Classifier  
**Training Script:** [train_url_rf.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/train_url_rf.py)  
**Metrics Artifact:** [url_rf_metrics.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/url_rf_metrics.json)  
**Policy:** All metrics below are actual held-out evaluation results generated with `RANDOM_SEED = 42`. No performance results were invented.

---

## 1. Dataset & Feature Configuration

- **Source Dataset:** `phishing_urls_cleaned.csv` (`11,429` deduplicated URLs across `8,241` unique hostnames)
- **Feature Extractor:** Pure-static URL extractor ([url_features.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/url_features.py)) — zero DNS/HTTP/WHOIS calls, zero URL execution
- **Feature Count & Order:** `25` static features locked in [url_feature_config.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/artifacts/url_feature_config.json)
- **Target Encoding:** `0 = legitimate`, `1 = phishing`

---

## 2. Leak-Free Stratified Train/Test Split

Because multiple URLs in the dataset share the same hostname (e.g., repeated paths on the same phishing or documentation domain), a naive row-level split would leak hostnames across train and test sets. To prevent data leakage, splitting used **`StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)`** grouped by parsed hostname:

| Split | Rows | Legitimate (`0`) | Phishing (`1`) | Unique Hostnames | Host Overlap |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Train (80%)** | `9,150` | `4,574` | `4,576` | `6,604` | — |
| **Test (20%)** | `2,279` | `1,141` | `1,138` | `1,637` | **`0`** |

---

## 3. Hyperparameter Tuning (`RandomizedSearchCV`)

Hyperparameter search ran strictly on the training split using `RandomizedSearchCV(n_iter=16, cv=StratifiedGroupKFold(4), scoring="f1", random_state=42)`:

- **Best 4-Fold Grouped CV F1-Score:** `0.851932`
- **Selected Best Hyperparameters:**
  - `n_estimators`: `150`
  - `max_features`: `"log2"`
  - `min_samples_split`: `10`
  - `min_samples_leaf`: `1`
  - `max_depth`: `null` (unbounded)
  - `class_weight`: `null`

---

## 4. Actual Held-Out Test Evaluation (`n = 2,279`)

| Metric | Score |
| :--- | :---: |
| **Accuracy** | **`0.839842`** (`83.98%`) |
| **Precision (Phishing)** | **`0.842946`** (`84.29%`) |
| **Recall (Phishing)** | **`0.834798`** (`83.48%`) |
| **F1-Score (Phishing)** | **`0.838852`** (`83.89%`) |
| **ROC-AUC** | **`0.923013`** |

### Per-Class Breakdown
- **Legitimate (`0`, support `1,141`):** Precision `0.8368`, Recall `0.8449`, F1 `0.8408`
- **Phishing (`1`, support `1,138`):** Precision `0.8429`, Recall `0.8348`, F1 `0.8389`

### Confusion Matrix
| Actual \ Predicted | Legitimate (`0`) | Phishing (`1`) |
| :--- | :---: | :---: |
| **Legitimate (`0`)** | **964** (TN) | **177** (FP) |
| **Phishing (`1`)** | **188** (FN) | **950** (TP) |

---

## 5. Top 10 Feature Importances (Gini Importance)

| Rank | Feature | Importance |
| :---: | :--- | :---: |
| 1 | `url_entropy` | `0.100006` |
| 2 | `domain_entropy` | `0.097970` |
| 3 | `suspicious_keyword_count` | `0.085525` |
| 4 | `digit_ratio` | `0.077857` |
| 5 | `path_length` | `0.074831` |
| 6 | `digit_count` | `0.073077` |
| 7 | `domain_length` | `0.072111` |
| 8 | `subdomain_count` | `0.069963` |
| 9 | `url_length` | `0.069631` |
| 10 | `slash_count` | `0.064866` |

---

## 6. Saved Artifacts & Reproducibility

- **Model File:** `backend/ml/artifacts/url_random_forest.joblib` (`3,991,650` bytes, `compress=3`)
- **Feature Config:** [url_feature_config.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI – AI-Powered Phishing & Cyber Threat Detection Platform/backend/ml/artifacts/url_feature_config.json)
- **Full Metrics JSON:** [url_rf_metrics.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI – AI-Powered Phishing & Cyber Threat Detection Platform/backend/ml/reports/url_rf_metrics.json)

```powershell
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\python.exe backend\ml\train_url_rf.py
```
