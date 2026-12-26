# CyberShield AI — Complete ML Model Evaluation Report

**Phase:** Day 10 — Held-Out Evaluation, Curves, Calibration, Edge Cases & Limitations  
**Selected Model:** `XGBClassifier` (`url_selected_model.joblib`)  
**Evaluation Script:** [evaluate_url_model.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/evaluate_url_model.py)  
**Evaluation JSON:** [url_model_evaluation.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/url_model_evaluation.json)

> **Important Disclaimer:** CyberShield AI provides **probabilistic risk estimation** based solely on static URL patterns. It does **not** guarantee phishing detection, nor does it replace multi-layered defenses (DNS reputation, email authentication, browser isolation, or human analyst review).

---

## 1. Training vs. Inference Preprocessing Parity

- Verified that [url_selected_model_config.json](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/artifacts/url_selected_model_config.json) matches `URL_FEATURE_NAMES` (`25` features) from [url_features.py](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/url_features.py) in exact order.
- Verified `predict_single_url_static()` (single-URL runtime path) produces identical predicted probabilities (within `1e-5`) to batch training feature extraction (`extract_url_features_dataframe`) on held-out test samples.

---

## 2. Held-Out Test Dataset Evaluation (`n = 2,279`, `host_overlap = 0`)

Evaluated strictly on the untouched hostname-disjoint test split (`1,141` legitimate, `1,138` phishing) at default `0.50` probability threshold:

| Metric | Measured Value |
| :--- | :---: |
| **Accuracy** | `0.842475` (`84.25%`) |
| **Precision (PPV)** | `0.856359` (`85.64%`) |
| **Recall / True Positive Rate (TPR)** | `0.822496` (`82.25%`) |
| **Specificity / True Negative Rate (TNR)** | `0.862401` (`86.24%`) |
| **F1-Score** | `0.839086` (`83.91%`) |
| **ROC-AUC** | **`0.922661`** |
| **Average Precision (PR-AUC)** | **`0.931386`** |
| **False Positive Rate (FPR = FP / (FP + TN))** | **`0.137599`** (`13.76%`) |
| **False Negative Rate (FNR = FN / (FN + TP))** | **`0.177504`** (`17.75%`) |
| **Confusion Matrix (`TN, FP, FN, TP`)** | `TN=984, FP=157, FN=202, TP=936` |

---

## 3. ROC, Precision-Recall & Threshold Sensitivity Analysis

### Generated Curve Figures
- **ROC Curve (`ROC-AUC = 0.922661`):** [url_roc_curve.png](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/figures/url_roc_curve.png)
- **Precision-Recall Curve (`AP = 0.931386`):** [url_pr_curve.png](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/figures/url_pr_curve.png)
- **Calibration Curve (Reliability Diagram):** [url_calibration_curve.png](file:///c:/Users/kunal/Desktop/CyberShield%20AI%20–%20AI-Powered%20Phishing%20%26%20Cyber%20Threat%20Detection%20Platform/backend/ml/reports/figures/url_calibration_curve.png)

### CyberShield Risk-Band Threshold Trade-offs
| Probability Cutoff | Accuracy | Precision | Recall | F1-Score | FPR | FNR |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`0.40`** (`Suspicious` cutoff) | `0.845108` | `0.827356` | `0.871705` | `0.848952` | `18.14%` | `12.83%` |
| **`0.50`** (Default binary) | `0.842475` | `0.856359` | `0.822496` | `0.839086` | `13.76%` | `17.75%` |
| **`0.70`** (`Phishing` cutoff) | `0.826240` | `0.900648` | `0.732865` | `0.808140` | `8.06%` | `26.71%` |

- Raising the threshold to `0.70` cuts false alarms (`FPR`) from `13.76%` down to `8.06%` (`90.06%` precision), while lowering the suspicious warning threshold to `0.40` catches `87.17%` of phishing URLs (`FNR` drops to `12.83%`).

---

## 4. Probability Calibration Check

- **Brier Score:** `0.111117` (lower is better; `0.25` is uninformative 50/50 baseline)
- **Log Loss:** `0.356070`
- **Expected Calibration Error (ECE, 10 uniform bins):** **`0.031021`** (`~3.10%` weighted calibration error)
- **Maximum Calibration Error (MCE):** `0.137027` (observed in the mid-high `[0.7, 0.8)` bin)

| Probability Bin | Samples | Mean Predicted Prob | Observed Phishing Fraction | Abs Gap |
| :--- | :---: | :---: | :---: | :---: |
| `[0.0, 0.1)` | `582` | `0.0347` | `0.0636` | `0.0289` |
| `[0.1, 0.2)` | `231` | `0.1462` | `0.1385` | `0.0077` |
| `[0.2, 0.3)` | `147` | `0.2450` | `0.2245` | `0.0205` |
| `[0.3, 0.4)` | `120` | `0.3473` | `0.3667` | `0.0194` |
| `[0.4, 0.5)` | `106` | `0.4527` | `0.5283` | `0.0757` |
| `[0.5, 0.6)` | `89` | `0.5489` | `0.6067` | `0.0579` |
| `[0.6, 0.7)` | `78` | `0.6542` | `0.6154` | `0.0388` |
| `[0.7, 0.8)` | `105` | `0.7466` | `0.6095` | `0.1370` |
| `[0.8, 0.9)` | `134` | `0.8531` | `0.7910` | `0.0620` |
| `[0.9, 1.0]` | `687` | `0.9780` | `0.9665` | `0.0115` |

Overall calibration is strong at the high-confidence tails (`[0.0, 0.4)` and `[0.9, 1.0]`, where `1,767` of `2,279` test samples lie), with slight overconfidence in the `[0.7, 0.8)` region (`0.7466` predicted vs `0.6095` observed).

---

## 5. Unseen URL Probes & Malformed URL Safety Tests

All probes ran purely statically in memory; **no URL was ever fetched, resolved, or executed**.

### Unseen Example URLs (Qualitative Probe)
| Category | URL | Phishing Prob | Risk Band |
| :--- | :--- | :---: | :---: |
| `benign_repo` | `https://github.com/fastapi/fastapi` | `0.298095` | `legitimate` |
| `benign_docs` | `https://docs.python.org/3/library/urllib.parse.html` | `0.696420` | `suspicious` |
| `benign_edu` | `https://ocw.mit.edu/courses/mathematics/` | `0.791928` | `phishing` |
| `shortener_link` | `https://bit.ly/3xYzAbc` | `0.981279` | `phishing` |
| `phish_lure_keywords` | `http://secure-login-verify-paypal.account-update.example.net/auth?session=9812` | `0.994731` | `phishing` |
| `phish_ip_host` | `http://192.0.2.45:8080/webmail/login/verify.php?user=admin` | `0.998569` | `phishing` |

### Malformed & Dangerous Input Handling (`9/9` Safely Rejected)
- Tested `""`, `"   "`, `None`, `"javascript:alert(1)"`, `"data:text/html,<script>alert(1)</script>"`, `"http://"`, `"https://example.com:badport/login"`, `"https://bad..domain.com/"`, and oversized `> 2,048`-char URLs.
- **Strict mode (`strict=True`):** `9/9` raised `InvalidURLError` cleanly before inference.
- **Non-strict fallback (`strict=False`):** Returned finite fallback predictions without crashes or exceptions.

---

## 6. Documented Model Limitations

1. **False Positives on Deep Subdomain / Multi-Segment Documentation URLs:** As observed on `https://ocw.mit.edu/courses/mathematics/` (`0.7919`) and `https://docs.python.org/3/library/urllib.parse.html` (`0.6964`), non-`www` subdomains combined with deep slash paths can trigger elevated phishing scores because the model inspects **only** static URL syntax without domain allowlists, SSL certificate chains, or page content.
2. **Compromised Legitimate Hosts & Clean-Looking Phishing Domains:** Attackers hosting phishing kits on short, clean domains or compromised reputable platforms (e.g., cloud storage, link shorteners) may resemble legitimate URLs lexically (`17.75%` FNR at `0.50` cutoff).
3. **Opaque URL Shorteners:** Shortened URLs (`bit.ly`, `tinyurl.com`) conceal their final destination; static analysis flags the shortener pattern itself rather than evaluating the hidden target.
4. **No Live Network, WHOIS, or DOM Context:** By design (zero-execution safety policy), the model cannot inspect domain registration age, DNS records, HTTP redirects, or rendered login forms.
5. **Dataset Distribution & Concept Drift:** Trained on a 2021 URL benchmark (`11,429` URLs); phishing tactics and TLDs evolve continuously, so periodic retraining and calibration monitoring are required in production.
6. **Decision-Support Only:** Outputs are probabilistic risk indicators—never guaranteed detection.
