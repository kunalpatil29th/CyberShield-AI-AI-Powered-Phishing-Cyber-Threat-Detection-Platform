"""Data ingestion, validation, cleaning, and preprocessing for phishing URL datasets.

Datasets supported (no synthetic or invented records/labels):
1. Web Page Phishing Detection Dataset (Hannousse & Yahiouche, 2021)
   - Source DOI: 10.17632/c2gw7fy2j4.3 (HuggingFace mirror: pirocheto/phishing-url)
   - License: CC BY 4.0
2. UCI Phishing Websites Dataset (Mohammad, Thabtah, & McCluskey)
   - Source: UCI Machine Learning Repository ID 327 (DOI: 10.24432/C51W2X)
   - License: CC BY 4.0
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
RAW_DATA_DIR = ML_DIR / "data" / "raw"
PROCESSED_DATA_DIR = ML_DIR / "data" / "processed"
REPORTS_DIR = ML_DIR / "reports"

MENDELEY_TRAIN_URL = (
    "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/train.parquet"
)
MENDELEY_TEST_URL = (
    "https://huggingface.co/datasets/pirocheto/phishing-url/resolve/main/data/test.parquet"
)
UCI_327_CSV_URL = "https://archive.ics.uci.edu/static/public/327/data.csv"

WHOIS_SENTINEL_COLUMNS = ("domain_age", "domain_registration_length")


@dataclass
class CleaningSummary:
    """Actual observed statistics emitted during dataset preprocessing."""

    dataset_name: str
    source_reference: str
    license: str
    raw_rows: int
    raw_columns: int
    missing_values_total: int
    missing_target_or_id_dropped: int
    exact_duplicates_removed: int
    url_duplicates_removed: int
    conflicting_url_labels_removed: int
    zero_variance_columns_dropped: list[str]
    sentinel_negative_counts: dict[str, int]
    cleaned_rows: int
    cleaned_columns: int
    class_distribution_before: dict[str, int]
    class_distribution_after: dict[str, int]


def _ensure_directories() -> None:
    RAW_DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _download_file(url: str, destination: Path) -> None:
    """Stream-download a public dataset artifact if not already cached locally."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with httpx.stream("GET", url, follow_redirects=True, timeout=120.0) as response:
        response.raise_for_status()
        with destination.open("wb") as handle:
            for chunk in response.iter_bytes(chunk_size=65536):
                handle.write(chunk)


def load_raw_mendeley_dataset(download_if_missing: bool = False) -> pd.DataFrame:
    """Load the raw Mendeley/HuggingFace Web Page Phishing Detection dataset."""
    train_path = RAW_DATA_DIR / "mendeley_train.parquet"
    test_path = RAW_DATA_DIR / "mendeley_test.parquet"

    if download_if_missing:
        if not train_path.exists():
            _download_file(MENDELEY_TRAIN_URL, train_path)
        if not test_path.exists():
            _download_file(MENDELEY_TEST_URL, test_path)

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"Raw Mendeley parquet files not found in {RAW_DATA_DIR}. "
            "Pass download_if_missing=True or download them first."
        )

    train_df = pd.read_parquet(train_path, engine="fastparquet")
    test_df = pd.read_parquet(test_path, engine="fastparquet")
    return pd.concat([train_df, test_df], ignore_index=True)


def load_raw_uci_327_dataset(download_if_missing: bool = False) -> pd.DataFrame:
    """Load the raw UCI Phishing Websites (ID 327) dataset."""
    csv_path = RAW_DATA_DIR / "uci_phishing_websites_327.csv"
    if download_if_missing and not csv_path.exists():
        _download_file(UCI_327_CSV_URL, csv_path)

    if not csv_path.exists():
        raise FileNotFoundError(f"Raw UCI 327 CSV not found at {csv_path}.")
    return pd.read_csv(csv_path)


def _is_valid_static_url(raw_url: str) -> bool:
    """Statically validate that a URL string parses with a scheme and hostname."""
    if not isinstance(raw_url, str):
        return False
    stripped = raw_url.strip()
    if not stripped:
        return False
    parsed = urlparse(stripped)
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def clean_mendeley_dataset(raw_df: pd.DataFrame) -> tuple[pd.DataFrame, CleaningSummary]:
    """Clean, validate, and standardize the Web Page Phishing Detection dataset."""
    df = raw_df.copy()
    raw_rows, raw_columns = df.shape
    missing_values_total = int(df.isna().sum().sum())

    if "url" not in df.columns or "status" not in df.columns:
        raise ValueError("Expected 'url' and 'status' columns in Mendeley phishing dataset.")

    raw_class_dist = {
        str(k): int(v) for k, v in df["status"].value_counts(dropna=False).to_dict().items()
    }

    # Normalize URL whitespace and status strings
    df["url"] = df["url"].astype(str).str.strip()
    df["status"] = df["status"].astype(str).str.strip().str.lower()

    # Drop records with missing/invalid URLs or unrecognized labels
    valid_mask = (
        df["url"].apply(_is_valid_static_url)
        & df["status"].isin({"phishing", "legitimate"})
    )
    missing_target_or_id_dropped = int((~valid_mask).sum())
    df = df.loc[valid_mask].copy()

    # Standardize binary target: 1 = phishing, 0 = legitimate
    df["label"] = (df["status"] == "phishing").astype(int)
    df["label_name"] = np.where(df["label"] == 1, "phishing", "legitimate")

    # Remove exact row duplicates first
    before_exact = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    exact_duplicates_removed = before_exact - len(df)

    # Identify URLs with conflicting labels and drop them; deduplicate repeated URLs
    label_nunique = df.groupby("url")["label"].nunique()
    conflicting_urls = set(label_nunique[label_nunique > 1].index)
    conflicting_url_labels_removed = int(df["url"].isin(conflicting_urls).sum())
    if conflicting_url_labels_removed > 0:
        df = df.loc[~df["url"].isin(conflicting_urls)].copy()

    before_url_dedup = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    url_duplicates_removed = before_url_dedup - len(df)

    # Track and drop zero-variance constant numeric columns
    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    zero_var_cols = [
        col for col in numeric_cols if col != "label" and df[col].nunique(dropna=False) <= 1
    ]
    if zero_var_cols:
        df = df.drop(columns=zero_var_cols)

    # Audit and handle negative WHOIS sentinel values (-1) transparently
    sentinel_counts: dict[str, int] = {}
    for col in WHOIS_SENTINEL_COLUMNS:
        if col in df.columns:
            neg_mask = df[col] < 0
            neg_count = int(neg_mask.sum())
            sentinel_counts[col] = neg_count
            if neg_count > 0:
                df[f"{col}_missing"] = neg_mask.astype(int)
                median_val = float(df.loc[~neg_mask, col].median()) if (~neg_mask).any() else 0.0
                df[col] = df[col].astype(float)
                df.loc[neg_mask, col] = median_val

    # Handle any remaining missing numeric values with column median
    for col in df.select_dtypes(include=[np.number]).columns:
        if df[col].isna().any():
            df[col] = df[col].fillna(float(df[col].median()))

    # Put url, label, label_name first for readability
    front_cols = ["url", "label", "label_name"]
    remaining_cols = [c for c in df.columns if c not in front_cols and c != "status"]
    df = df[front_cols + remaining_cols].reset_index(drop=True)

    cleaned_class_dist = {
        str(k): int(v) for k, v in df["label_name"].value_counts().to_dict().items()
    }

    summary = CleaningSummary(
        dataset_name="Web Page Phishing Detection (Hannousse & Yahiouche, 2021)",
        source_reference="DOI: 10.17632/c2gw7fy2j4.3 | Mirror: pirocheto/phishing-url",
        license="CC BY 4.0",
        raw_rows=int(raw_rows),
        raw_columns=int(raw_columns),
        missing_values_total=missing_values_total,
        missing_target_or_id_dropped=missing_target_or_id_dropped,
        exact_duplicates_removed=exact_duplicates_removed,
        url_duplicates_removed=url_duplicates_removed,
        conflicting_url_labels_removed=conflicting_url_labels_removed,
        zero_variance_columns_dropped=zero_var_cols,
        sentinel_negative_counts=sentinel_counts,
        cleaned_rows=int(df.shape[0]),
        cleaned_columns=int(df.shape[1]),
        class_distribution_before=raw_class_dist,
        class_distribution_after=cleaned_class_dist,
    )
    return df, summary


def clean_uci_327_dataset(raw_df: pd.DataFrame) -> tuple[pd.DataFrame, CleaningSummary]:
    """Clean and standardize the UCI Phishing Websites (ID 327) dataset."""
    df = raw_df.copy()
    raw_rows, raw_columns = df.shape
    missing_values_total = int(df.isna().sum().sum())

    if "result" not in df.columns:
        raise ValueError("Expected 'result' target column in UCI Phishing Websites (327) dataset.")

    raw_class_dist = {
        str(k): int(v) for k, v in df["result"].value_counts(dropna=False).to_dict().items()
    }

    valid_mask = df["result"].isin([-1, 1])
    missing_target_or_id_dropped = int((~valid_mask).sum())
    df = df.loc[valid_mask].copy()

    # In UCI 327: -1 = phishing, 1 = legitimate
    df["label"] = (df["result"] == -1).astype(int)
    df["label_name"] = np.where(df["label"] == 1, "phishing", "legitimate")
    df = df.drop(columns=["result"])

    before_exact = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    exact_duplicates_removed = before_exact - len(df)

    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    zero_var_cols = [
        col for col in numeric_cols if col != "label" and df[col].nunique(dropna=False) <= 1
    ]
    if zero_var_cols:
        df = df.drop(columns=zero_var_cols)

    cleaned_class_dist = {
        str(k): int(v) for k, v in df["label_name"].value_counts().to_dict().items()
    }

    summary = CleaningSummary(
        dataset_name="UCI Phishing Websites Dataset (ID 327)",
        source_reference="https://archive.ics.uci.edu/dataset/327/phishing+websites (DOI: 10.24432/C51W2X)",
        license="CC BY 4.0",
        raw_rows=int(raw_rows),
        raw_columns=int(raw_columns),
        missing_values_total=missing_values_total,
        missing_target_or_id_dropped=missing_target_or_id_dropped,
        exact_duplicates_removed=exact_duplicates_removed,
        url_duplicates_removed=0,
        conflicting_url_labels_removed=0,
        zero_variance_columns_dropped=zero_var_cols,
        sentinel_negative_counts={},
        cleaned_rows=int(df.shape[0]),
        cleaned_columns=int(df.shape[1]),
        class_distribution_before=raw_class_dist,
        class_distribution_after=cleaned_class_dist,
    )
    return df, summary


def run_preprocessing(download_if_missing: bool = False) -> dict[str, Any]:
    """Run full preprocessing pipeline on both documented datasets and save outputs."""
    _ensure_directories()

    raw_mendeley = load_raw_mendeley_dataset(download_if_missing=download_if_missing)
    cleaned_mendeley, mendeley_summary = clean_mendeley_dataset(raw_mendeley)
    mendeley_out = PROCESSED_DATA_DIR / "phishing_urls_cleaned.csv"
    cleaned_mendeley.to_csv(mendeley_out, index=False)

    raw_uci = load_raw_uci_327_dataset(download_if_missing=download_if_missing)
    cleaned_uci, uci_summary = clean_uci_327_dataset(raw_uci)
    uci_out = PROCESSED_DATA_DIR / "uci_phishing_websites_cleaned.csv"
    cleaned_uci.to_csv(uci_out, index=False)

    report = {
        "primary_url_dataset": {
            "output_file": str(mendeley_out.relative_to(ML_DIR.parent)),
            **asdict(mendeley_summary),
        },
        "secondary_uci_327_dataset": {
            "output_file": str(uci_out.relative_to(ML_DIR.parent)),
            **asdict(uci_summary),
        },
    }

    summary_path = REPORTS_DIR / "preprocessing_summary.json"
    summary_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary_report = run_preprocessing(download_if_missing=True)
    print(json.dumps(summary_report, indent=2))
