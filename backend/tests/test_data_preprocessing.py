"""Tests for phishing URL dataset preprocessing, quality checks, and EDA pipeline."""

import pandas as pd
import pytest

from ml.data_preprocessing import (
    PROCESSED_DATA_DIR,
    REPORTS_DIR,
    clean_mendeley_dataset,
    clean_uci_327_dataset,
)
from ml.eda import compute_mendeley_eda, compute_uci_327_eda


def test_clean_mendeley_dataset_handles_duplicates_missing_and_sentinels() -> None:
    raw = pd.DataFrame(
        [
            {
                "url": "https://example.com/home",
                "length_url": 24,
                "constant_col": 0,
                "domain_age": 400,
                "domain_registration_length": 365,
                "status": "legitimate",
            },
            {
                # Exact duplicate URL -> should be deduplicated
                "url": "https://example.com/home",
                "length_url": 24,
                "constant_col": 0,
                "domain_age": 400,
                "domain_registration_length": 365,
                "status": "legitimate",
            },
            {
                # Invalid URL -> should be dropped
                "url": "not-a-valid-url",
                "length_url": 15,
                "constant_col": 0,
                "domain_age": 100,
                "domain_registration_length": 100,
                "status": "phishing",
            },
            {
                # Conflicting labels for same URL -> both should be dropped
                "url": "http://conflict.example.net/login",
                "length_url": 33,
                "constant_col": 0,
                "domain_age": 10,
                "domain_registration_length": 30,
                "status": "phishing",
            },
            {
                "url": "http://conflict.example.net/login",
                "length_url": 33,
                "constant_col": 0,
                "domain_age": 10,
                "domain_registration_length": 30,
                "status": "legitimate",
            },
            {
                # Valid phishing with missing numeric & -1 WHOIS sentinel
                "url": "http://verify-login.example.org/auth",
                "length_url": None,
                "constant_col": 0,
                "domain_age": -1,
                "domain_registration_length": -1,
                "status": "phishing",
            },
        ]
    )

    cleaned, summary = clean_mendeley_dataset(raw)

    assert summary.raw_rows == 6
    assert summary.missing_target_or_id_dropped == 1
    assert summary.conflicting_url_labels_removed == 2
    assert "constant_col" in summary.zero_variance_columns_dropped
    assert summary.cleaned_rows == 2
    assert cleaned["url"].nunique() == 2
    assert cleaned.isna().sum().sum() == 0
    assert set(cleaned["label"].tolist()) == {0, 1}
    assert cleaned.loc[cleaned["label"] == 1, "domain_age_missing"].iloc[0] == 1
    assert cleaned.loc[cleaned["label"] == 1, "domain_age"].iloc[0] == 400.0


def test_clean_uci_327_dataset_deduplicates_and_maps_labels() -> None:
    raw = pd.DataFrame(
        [
            {"sslfinal_state": 1, "prefix_suffix": -1, "const": 1, "result": 1},
            {"sslfinal_state": 1, "prefix_suffix": -1, "const": 1, "result": 1},
            {"sslfinal_state": -1, "prefix_suffix": 1, "const": 1, "result": -1},
        ]
    )

    cleaned, summary = clean_uci_327_dataset(raw)

    assert summary.exact_duplicates_removed == 1
    assert "const" in summary.zero_variance_columns_dropped
    assert summary.cleaned_rows == 2
    assert summary.class_distribution_after == {"legitimate": 1, "phishing": 1}
    assert set(cleaned["label"].tolist()) == {0, 1}


def test_saved_cleaned_datasets_and_eda_outputs_match_actual_counts() -> None:
    mendeley_csv = PROCESSED_DATA_DIR / "phishing_urls_cleaned.csv"
    uci_csv = PROCESSED_DATA_DIR / "uci_phishing_websites_cleaned.csv"
    prep_json = REPORTS_DIR / "preprocessing_summary.json"
    eda_json = REPORTS_DIR / "eda_report.json"

    if not mendeley_csv.exists():
        pytest.skip("Cleaned datasets not present in workspace")

    m_df = pd.read_csv(mendeley_csv)
    u_df = pd.read_csv(uci_csv)

    assert m_df.shape == (11429, 86)
    assert m_df.isna().sum().sum() == 0
    assert m_df["url"].duplicated().sum() == 0
    assert u_df.shape == (5849, 32)
    assert u_df.isna().sum().sum() == 0
    assert u_df.duplicated().sum() == 0
    assert prep_json.exists()
    assert eda_json.exists()

    m_eda = compute_mendeley_eda(m_df)
    u_eda = compute_uci_327_eda(u_df)
    assert m_eda["cleaned_quality_checks"]["row_count"] == 11429
    assert u_eda["cleaned_quality_checks"]["row_count"] == 5849
