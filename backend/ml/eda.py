"""Exploratory Data Analysis (EDA) and data quality reporting for cleaned phishing datasets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import numpy as np
import pandas as pd

from ml.data_preprocessing import PROCESSED_DATA_DIR, REPORTS_DIR


def _extract_scheme(url: str) -> str:
    return urlparse(str(url)).scheme.lower() or "unknown"


def _extract_tld(url: str) -> str:
    hostname = (urlparse(str(url)).hostname or "").strip(".")
    if "." not in hostname:
        return "none"
    return hostname.rsplit(".", 1)[-1].lower()


def compute_class_balance(series: pd.Series) -> dict[str, Any]:
    """Compute exact counts and percentages per class label."""
    counts = series.value_counts()
    total = int(len(series))
    return {
        str(label): {
            "count": int(count),
            "percentage": round((int(count) / total) * 100.0, 2) if total else 0.0,
        }
        for label, count in counts.items()
    }


def compute_mendeley_eda(df: pd.DataFrame) -> dict[str, Any]:
    """Compute authentic EDA statistics on the cleaned Mendeley phishing URL dataset."""
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Cleaned URL dataset must contain 'url' and 'label' columns.")

    working = df.copy()
    working["scheme"] = working["url"].apply(_extract_scheme)
    working["tld"] = working["url"].apply(_extract_tld)

    # Class-wise summary for key lexical URL indicators
    lexical_cols = [
        c
        for c in (
            "length_url",
            "length_hostname",
            "nb_dots",
            "nb_hyphens",
            "nb_subdomains",
            "ratio_digits_url",
            "phish_hints",
            "ip",
            "shortening_service",
        )
        if c in working.columns
    ]

    by_class_means: dict[str, dict[str, float]] = {}
    for label_name, group in working.groupby("label_name"):
        by_class_means[str(label_name)] = {
            col: round(float(group[col].mean()), 4) for col in lexical_cols
        }

    # URL length percentiles overall & by class
    url_len_stats = {}
    if "length_url" in working.columns:
        url_len_stats = {
            "min": int(working["length_url"].min()),
            "median": float(working["length_url"].median()),
            "mean": round(float(working["length_url"].mean()), 2),
            "p95": float(working["length_url"].quantile(0.95)),
            "p99": float(working["length_url"].quantile(0.99)),
            "max": int(working["length_url"].max()),
        }

    # Scheme distribution per class (http vs https)
    scheme_by_class = {
        str(label_name): {str(k): int(v) for k, v in grp["scheme"].value_counts().items()}
        for label_name, grp in working.groupby("label_name")
    }

    # Top 10 TLDs overall and phishing rate per top TLD
    top_tlds = working["tld"].value_counts().head(10).index.tolist()
    tld_stats = []
    for tld in top_tlds:
        subset = working[working["tld"] == tld]
        tld_stats.append(
            {
                "tld": tld,
                "total": int(len(subset)),
                "phishing_count": int((subset["label"] == 1).sum()),
                "legitimate_count": int((subset["label"] == 0).sum()),
                "phishing_rate_pct": round(float(subset["label"].mean() * 100.0), 2),
            }
        )

    # Top absolute correlations with binary phishing label (excluding target/indicator leakage)
    numeric_df = working.select_dtypes(include=[np.number]).drop(
        columns=["label"], errors="ignore"
    )
    corrs = numeric_df.corrwith(working["label"]).dropna()
    top_positive = [
        {"feature": feat, "pearson_corr": round(float(val), 4)}
        for feat, val in corrs.sort_values(ascending=False).head(10).items()
    ]
    top_negative = [
        {"feature": feat, "pearson_corr": round(float(val), 4)}
        for feat, val in corrs.sort_values(ascending=True).head(10).items()
    ]

    # Data quality verification on cleaned table
    quality_checks = {
        "row_count": int(df.shape[0]),
        "column_count": int(df.shape[1]),
        "missing_values": int(df.isna().sum().sum()),
        "duplicate_rows": int(df.duplicated().sum()),
        "duplicate_urls": int(df["url"].duplicated().sum()),
        "infinite_values": int(np.isinf(numeric_df.to_numpy()).sum()),
    }

    return {
        "class_balance": compute_class_balance(working["label_name"]),
        "url_length_distribution": url_len_stats,
        "lexical_means_by_class": by_class_means,
        "scheme_by_class": scheme_by_class,
        "top_tlds": tld_stats,
        "top_positive_correlations_with_phishing": top_positive,
        "top_negative_correlations_with_phishing": top_negative,
        "cleaned_quality_checks": quality_checks,
    }


def compute_uci_327_eda(df: pd.DataFrame) -> dict[str, Any]:
    """Compute authentic EDA statistics on the cleaned UCI 327 Phishing Websites dataset."""
    numeric_df = df.select_dtypes(include=[np.number]).drop(columns=["label"], errors="ignore")
    corrs = numeric_df.corrwith(df["label"]).dropna()

    return {
        "class_balance": compute_class_balance(df["label_name"]),
        "top_positive_correlations_with_phishing": [
            {"feature": feat, "pearson_corr": round(float(val), 4)}
            for feat, val in corrs.sort_values(ascending=False).head(8).items()
        ],
        "top_negative_correlations_with_phishing": [
            {"feature": feat, "pearson_corr": round(float(val), 4)}
            for feat, val in corrs.sort_values(ascending=True).head(8).items()
        ],
        "cleaned_quality_checks": {
            "row_count": int(len(df)),
            "column_count": int(df.shape[1]),
            "missing_values": int(df.isna().sum().sum()),
            "duplicate_rows": int(df.duplicated().sum()),
        },
    }


def run_eda() -> dict[str, Any]:
    """Run full EDA on cleaned datasets and save eda_report.json."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    mendeley_path = PROCESSED_DATA_DIR / "phishing_urls_cleaned.csv"
    uci_path = PROCESSED_DATA_DIR / "uci_phishing_websites_cleaned.csv"

    if not mendeley_path.exists() or not uci_path.exists():
        raise FileNotFoundError(
            "Cleaned datasets not found. Run backend/ml/data_preprocessing.py first."
        )

    mendeley_df = pd.read_csv(mendeley_path)
    uci_df = pd.read_csv(uci_path)

    report = {
        "primary_url_dataset_eda": compute_mendeley_eda(mendeley_df),
        "secondary_uci_327_eda": compute_uci_327_eda(uci_df),
    }

    out_path = REPORTS_DIR / "eda_report.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    eda_output = run_eda()
    print(json.dumps(eda_output, indent=2))
