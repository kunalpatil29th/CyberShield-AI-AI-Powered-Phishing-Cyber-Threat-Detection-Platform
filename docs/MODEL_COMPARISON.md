# CyberShield AI — Phishing URL Model Comparison Report (Random Forest vs. XGBoost)

**Phase:** Day 9 — XGBoost Training, Tuning & Model Selection  
**Training & Comparison Script:** [train_url_xgb.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/train_url_xgb.py)  
**Metrics Artifact:** [url_model_comparison.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/url_model_comparison.json)  
**Policy:** Every metric below is an authentic evaluation result produced with `RANDOM_SEED = 42` on pure-static URL features. No accuracy or evaluation numbers were invented.

---

## 1. Leakage-Free Train / Validation / Test Split

To guarantee that neither URLs nor repeated hostnames leak across splits, `phishing_urls_cleaned.csv` (`11,429` URLs across `8,241` unique hostnames) was partitioned using nested **`StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)`** grouped by parsed hostname:

| Split | Rows | Legitimate (`0`) | Phishing (`1`) | Unique Hostnames | Host Overlap vs. Other Splits |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Train (~65%)** | `7,453` | `3,696` | `3,757` | `5,303` | `0` |
| **Validation (~15%)** | `1,697` | `878` | `819` | `1,301` | `0` |
| **Held-Out Test (~20%)** | `2,279` | `1,141` | `1,138` | `1,637` | `0` |

### Class Imbalance Check (Training Split)
- **Legitimate (`0`):** `3,696`
- **Phishing (`1`):** `3,757`
- **Minority / Majority Ratio:** `0.983764` (balanced; `scale_pos_weight = 1.0` applied cleanly without artificial oversampling).

---

## 2. Hyperparameter Tuning & Configurations

### XGBoost (`XGBClassifier`)
- **Tuning Method:** `ParameterSampler(n_iter=20)` with 4-fold `StratifiedGroupKFold` CV on the **Train** split only (`scoring="f1"`, `random_state=42`).
- **Best 4-Fold Grouped CV F1-Score:** `0.852450`
- **Selected Best Hyperparameters:**
  - `n_estimators`: `150`
  - `max_depth`: `8`
  - `learning_rate`: `0.1`
  - `min_child_weight`: `3`
  - `colsample_bytree`: `0.85`
  - `subsample`: `1.0`
  - `reg_lambda`: `1.0`

### Random Forest (`RandomForestClassifier` — Fair Baseline on Same Train Split)
- **Hyperparameters (from Day 8 tuning):** `n_estimators=150`, `max_features="log2"`, `min_samples_split=10`, `min_samples_leaf=1`, `max_depth=None`, `class_weight=None`.

---

## 3. Validation Performance & Model Selection (`n = 1,697`)

Model selection is strictly governed by **Validation F1-Score** (tie-breaker: Validation ROC-AUC) without looking at the held-out Test split.

| Metric (Validation Split) | Random Forest | XGBoost | Winner |
| :--- | :---: | :---: | :---: |
| **Accuracy** | `0.857985` (`85.80%`) | **`0.863877`** (`86.39%`) | XGBoost |
| **Precision (Phishing)** | `0.868622` (`86.86%`) | **`0.883812`** (`88.38%`) | XGBoost |
| **Recall (Phishing)** | **`0.831502`** (`83.15%`) | `0.826618` (`82.66%`) | Random Forest |
| **F1-Score (Phishing)** | `0.849657` (`84.97%`) | **`0.854259`** (`85.43%`) | **XGBoost** |
| **ROC-AUC** | **`0.930999`** | `0.928991` | Random Forest |
| **Confusion Matrix (`[[TN, FP], [FN, TP]]`)** | `[[775, 103], [138, 681]]` | `[[789, 89], [142, 677]]` | XGBoost (`14` fewer FPs) |

- **Selected Primary Model:** **`XGBClassifier`** (higher validation F1-score `0.854259` vs `0.849657`, higher validation accuracy `86.39%`, and fewer false positives `89` vs `103`).

---

## 4. Untouched Held-Out Test Evaluation (`n = 2,279`)

| Metric (Held-Out Test Split) | Random Forest | XGBoost | Observation |
| :--- | :---: | :---: | :--- |
| **Accuracy** | **`0.844230`** (`84.42%`) | `0.842475` (`84.25%`) | Very close (`0.18%` diff) |
| **Precision (Phishing)** | `0.848620` (`84.86%`) | **`0.856359`** (`85.64%`) | XGBoost reduces false alarms |
| **Recall (Phishing)** | **`0.837434`** (`83.74%`) | `0.822496` (`82.25%`) | RF catches slightly more edge cases |
| **F1-Score (Phishing)** | **`0.842990`** (`84.30%`) | `0.839086` (`83.91%`) | Within `0.39%` on unseen hosts |
| **ROC-AUC** | `0.922620` | **`0.922661`** | Virtually identical ranking power |
| **Confusion Matrix (`[[TN, FP], [FN, TP]]`)** | `[[971, 170], [185, 953]]` | `[[984, 157], [202, 936]]` | Complementary FP/FN trade-off |

### Key Analytical Takeaways
1. **Complementary Strengths:** On unseen hostnames, **XGBoost** delivers higher Precision (`85.64%`, fewer legitimate sites falsely flagged) and a tiny `205,405`-byte (`~200 KB`) model footprint, whereas **Random Forest** achieves slightly higher Recall (`83.74%`). Keeping both models available for side-by-side comparison in CyberShield AI gives analysts transparency into model agreement.
2. **Top Feature Drivers (XGBoost Gain Importance):** `suspicious_keyword_count` (`0.334545`), `subdomain_count` (`0.074696`), `digit_count` (`0.074258`), `hyphen_count` (`0.051480`), `digit_ratio` (`0.049822`).

---

## 5. Saved Artifacts

- **XGBoost Model:** `backend/ml/artifacts/url_xgboost.joblib`
- **Validation-Selected Model (`XGBClassifier`):** `backend/ml/artifacts/url_selected_model.joblib` (`205,405` bytes)
- **Selected Model Config:** [url_selected_model_config.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/artifacts/url_selected_model_config.json)
- **Comparison Metrics JSON:** [url_model_comparison.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/url_model_comparison.json)
