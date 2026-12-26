# CyberShield AI — Phishing URL Dataset Documentation

**Phase:** Day 6 — Dataset Ingestion, Cleaning, Quality Audit & Exploratory Data Analysis  
**Policy:** Every statistic below is measured directly from the downloaded public datasets via [data_preprocessing.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/data_preprocessing.py) and [eda.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/eda.py). No records, labels, or metrics were invented.

---

## 1. Identified Dataset Sources & Licensing

| Role | Dataset Name | Authors / Citation | Source URL / DOI | License |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Raw URL + Feature Dataset** | **Web Page Phishing Detection Dataset** | Abdelhakim Hannousse & Salima Yahiouche (2021), *Engineering Applications of Artificial Intelligence* | DOI: `10.17632/c2gw7fy2j4.3` · Mirror: `huggingface.co/datasets/pirocheto/phishing-url` | **CC BY 4.0** |
| **Secondary Benchmark Dataset** | **UCI Phishing Websites Dataset (ID 327)** | Rami M. Mohammad, Fadi Thabtah, & Lee McCluskey | UCI ML Repository ID `327` · DOI: `10.24432/C51W2X` | **CC BY 4.0** |

### Why Both Datasets Are Used
- **Primary (`phishing_urls_cleaned.csv`):** Contains **11,429 unique raw `url` strings** alongside 83 cleaned lexical/page/domain features and binary `label` (`1 = phishing`, `0 = legitimate`). Having raw URLs enables pure-static URL feature extraction in subsequent ML days without relying on live webpage fetching.
- **Secondary (`uci_phishing_websites_cleaned.csv`):** Classic UCI Machine Learning Repository benchmark (`30` ternary `-1/0/1` features, no raw URL strings) kept cleanly deduplicated as a secondary reference benchmark.

---

## 2. Raw Schema & Label Inspection

### Primary Dataset (`pirocheto/phishing-url` / Mendeley)
- **Raw Dimensions:** `11,430` rows (`7,658` train + `3,772` test) × `89` columns (`url`, 87 numeric/feature columns, and `status`).
- **Original Labels (`status`):** `legitimate` (`5,715`), `phishing` (`5,715`).
- **Standardized Target Mapping:**
  - `label = 1`, `label_name = "phishing"` (originally `status == "phishing"`)
  - `label = 0`, `label_name = "legitimate"` (originally `status == "legitimate"`)

### Secondary Dataset (`UCI Phishing Websites ID 327`)
- **Raw Dimensions:** `11,055` rows × `31` columns (30 `int64` ternary features in `{-1, 0, 1}` + `result`).
- **Original Labels (`result`):** `1` (`6,157` legitimate), `-1` (`4,898` phishing).
- **Standardized Target Mapping:**
  - `label = 1`, `label_name = "phishing"` (originally `result == -1`)
  - `label = 0`, `label_name = "legitimate"` (originally `result == 1`)

---

## 3. Data Cleaning & Quality Audit (Actual Observed Counts)

| Audit Metric | Primary Dataset (Mendeley) | Secondary Dataset (UCI 327) |
| :--- | :---: | :---: |
| Raw Rows | `11,430` | `11,055` |
| Raw Columns | `89` | `31` |
| Missing Values (`NaN`) in Raw Data | `0` | `0` |
| Invalid URL / Unrecognized Label Rows Dropped | `0` | `0` |
| Exact Row Duplicates Removed | `0` | `5,206` |
| Duplicate Raw `url` Records Removed | `1` | `N/A` (no raw URL column) |
| Conflicting Labels on Same `url` Removed | `0` | `N/A` |
| Zero-Variance Constant Columns Dropped | `6` (`nb_or`, `ratio_nullHyperlinks`, `ratio_intRedirection`, `ratio_intErrors`, `submit_email`, `sfh`) | `0` |
| Negative Sentinel Values (`-1`) Handled | `domain_age`: `1,837`, `domain_registration_length`: `46` (flagged via `*_missing` & median-imputed) | `0` |
| **Cleaned Rows Saved** | **`11,429`** | **`5,849`** |
| **Cleaned Columns Saved** | **`86`** (`url`, `label`, `label_name` + 83 features) | **`32`** (`label`, `label_name` + 30 features) |

### Key Data Quality Findings
1. **UCI 327 Duplication:** Removing `5,206` exact duplicate rows (`47.1%` of raw rows) flips the majority class from legitimate (`6,157` vs `4,898`) to phishing (`3,019` vs `2,830`), demonstrating why deduplication before train/test splitting is mandatory to prevent optimistic leakage.
2. **Primary Dataset Constant Columns:** Six columns (`nb_or`, `ratio_nullHyperlinks`, `ratio_intRedirection`, `ratio_intErrors`, `submit_email`, `sfh`) had only a single constant value across all `11,430` rows and were removed.
3. **WHOIS Negative Sentinels:** `domain_age` (`1,837` rows) and `domain_registration_length` (`46` rows) used `-1` to encode unavailable WHOIS records; explicit `*_missing` indicator columns were added before median imputation.
4. **Post-Cleaning Verification:** Both cleaned CSVs pass `0` missing values, `0` duplicate rows, `0` duplicate URLs (primary), and `0` infinite values.

---

## 4. Class Distribution Analysis

### Primary Cleaned Dataset (`phishing_urls_cleaned.csv`, `n = 11,429`)
- **Legitimate (`label = 0`):** `5,715` (`50.0%`)
- **Phishing (`label = 1`):** `5,714` (`50.0%`)

### Secondary Cleaned Dataset (`uci_phishing_websites_cleaned.csv`, `n = 5,849`)
- **Phishing (`label = 1`):** `3,019` (`51.62%`)
- **Legitimate (`label = 0`):** `2,830` (`48.38%`)

---

## 5. Exploratory Data Analysis (EDA) Highlights

### 5.1 URL Length Distribution (Primary Dataset)
- **Min:** `12` chars · **Median:** `47.0` chars · **Mean:** `61.13` chars · **95th Percentile:** `131.6` chars · **99th Percentile:** `263.0` chars · **Max:** `1,641` chars.

### 5.2 Class-Wise Lexical Feature Means (`phishing_urls_cleaned.csv`)
| Feature | Legitimate Mean | Phishing Mean | Observation |
| :--- | :---: | :---: | :--- |
| `length_url` | `47.3815` | `74.8742` | Phishing URLs are ~58% longer on average |
| `length_hostname` | `18.5220` | `23.6582` | Longer hostnames / spoofing subdomains |
| `nb_dots` | `2.1972` | `2.7641` | Higher dot counts in phishing URLs |
| `nb_subdomains` | `2.1598` | `2.3035` | Slightly deeper subdomain structures |
| `ratio_digits_url` | `0.0213` | `0.0850` | ~4× higher digit ratio in phishing URLs |
| `phish_hints` | `0.0451` | `0.6104` | ~13.5× higher phishing keyword hints |
| `ip` (IP host flag) | `0.0355` | `0.2657` | `26.6%` of phishing URLs vs `3.6%` legitimate |
| `shortening_service` | `0.0885` | `0.1582` | Higher URL shortener usage in phishing |

### 5.3 URL Scheme Breakdown by Class
- **Legitimate (`n = 5,715`):** `http` = `3,172` (`55.5%`), `https` = `2,543` (`44.5%`)
- **Phishing (`n = 5,714`):** `http` = `3,810` (`66.7%`), `https` = `1,904` (`33.3%`) *(Note: `33.3%` of phishing URLs still use HTTPS, confirming HTTPS alone does not guarantee safety.)*

### 5.4 Top 5 Observed TLDs (`phishing_urls_cleaned.csv`)
- `.com`: `6,996` total (`48.16%` phishing)
- `.org`: `645` total (`15.19%` phishing)
- `.net`: `378` total (`57.94%` phishing)
- `.ru`: `294` total (`52.04%` phishing)
- `.uk`: `193` total (`38.86%` phishing)

### 5.5 Strongest Pearson Correlations with Phishing (`label = 1`)
- **Primary Dataset (Top Positive):** `google_index` (`+0.7311`), `ratio_digits_url` (`+0.3564`), `domain_in_title` (`+0.3428`), `phish_hints` (`+0.3354`), `ip` (`+0.3218`).
- **Primary Dataset (Top Negative):** `page_rank` (`-0.5112`), `nb_www` (`-0.4434`), `domain_age` (`-0.3782`), `nb_hyperlinks` (`-0.3426`).
- **UCI 327 Dataset:** `sslfinal_state` (`-0.6932`), `url_of_anchor` (`-0.6791`), `prefix_suffix` (`-0.3811`), `domain_registration_length` (`+0.2186`).

---

## 6. Reproducible Artifacts & Commands

- **Cleaned Datasets:**
  - `backend/ml/data/processed/phishing_urls_cleaned.csv`
  - `backend/ml/data/processed/uci_phishing_websites_cleaned.csv`
- **Generated Reports:**
  - [preprocessing_summary.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/preprocessing_summary.json)
  - [eda_report.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/eda_report.json)

```powershell
# Run preprocessing and EDA from project root
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\python.exe backend\ml\data_preprocessing.py
backend\.venv\Scripts\python.exe backend\ml\eda.py
```
