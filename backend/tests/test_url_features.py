"""Unit tests for pure-static URL feature extraction and invalid URL handling."""

import pandas as pd
import pytest

from ml.data_preprocessing import PROCESSED_DATA_DIR
from ml.url_features import (
    MAX_URL_LENGTH,
    URL_FEATURE_NAMES,
    InvalidURLError,
    count_subdomains,
    extract_url_feature_vector,
    extract_url_features,
    extract_url_features_dataframe,
    is_ip_hostname,
    is_shortener_hostname,
    shannon_entropy,
)


def test_extract_url_features_on_legitimate_https_url() -> None:
    url = "https://docs.python.org/3/library/urllib.parse.html"
    features = extract_url_features(url)

    assert tuple(features.keys()) == URL_FEATURE_NAMES
    assert features["url_length"] == float(len(url))
    assert features["domain_length"] == float(len("docs.python.org"))
    assert features["is_https"] == 1.0
    assert features["has_ip_address"] == 0.0
    assert features["subdomain_count"] == 1.0
    assert features["is_shortener"] == 0.0
    assert features["dot_count"] == 4.0
    assert features["hyphen_count"] == 0.0
    assert features["digit_count"] == 1.0
    assert features["url_entropy"] > 0.0


def test_extract_url_features_detects_phishing_indicators() -> None:
    url = "http://192.168.10.25:8080/secure-login//verify?account=user@1&token=99%20a"
    features = extract_url_features(url)

    assert features["is_https"] == 0.0
    assert features["has_ip_address"] == 1.0
    assert features["has_port"] == 1.0
    assert features["double_slash_in_path"] == 1.0
    assert features["at_symbol_count"] == 1.0
    assert features["percent_encoding_count"] == 1.0
    assert features["query_param_count"] == 2.0
    assert features["hyphen_count"] == 1.0
    assert features["suspicious_char_count"] >= 5.0
    assert features["suspicious_keyword_count"] >= 3.0


def test_shortener_punycode_and_https_token_indicators() -> None:
    short_url = "https://bit.ly/3xYzAbc"
    short_feats = extract_url_features(short_url)
    assert short_feats["is_shortener"] == 1.0
    assert is_shortener_hostname("www.tinyurl.com") is True
    assert is_shortener_hostname("notbit.ly") is False

    homo_url = "http://xn--pypal-4ve.com/https/login-verify"
    homo_feats = extract_url_features(homo_url)
    assert homo_feats["has_punycode"] == 1.0
    assert homo_feats["https_token_in_domain_or_path"] == 1.0
    assert homo_feats["domain_hyphen_count"] == 3.0


def test_helper_functions_and_edge_cases() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert is_ip_hostname("8.8.8.8") is True
    assert is_ip_hostname("2001:db8::1") is True
    assert is_ip_hostname("2130706433") is True
    assert is_ip_hostname("0x7f.0x0.0x0.0x1") is True
    assert is_ip_hostname("example.com") is False
    assert count_subdomains("example.com") == 0
    assert count_subdomains("a.b.example.com") == 2
    assert count_subdomains("192.168.1.1") == 0


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        None,
        12345,
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/file",
        "http://",
        "https:///missing-host",
        "https://example.com/space in path",
        "https://example.com/newline\nattack",
        "https://example.com:invalidport/path",
        "https://bad..domain.com/",
        f"https://example.com/{'a' * MAX_URL_LENGTH}",
    ],
)
def test_invalid_urls_handled_safely(bad_url) -> None:
    with pytest.raises(InvalidURLError):
        extract_url_features(bad_url, strict=True)

    safe_dict = extract_url_features(bad_url, strict=False)
    assert tuple(safe_dict.keys()) == URL_FEATURE_NAMES
    if isinstance(bad_url, str) and "space in path" in bad_url:
        assert safe_dict["url_length"] == float(len(bad_url))
    else:
        assert all(val == 0.0 for val in safe_dict.values())


def test_trailing_fqdn_dot_url_supported() -> None:
    feats = extract_url_features("http://summa.cash.", strict=True)
    assert feats["domain_length"] == float(len("summa.cash"))
    assert feats["is_https"] == 0.0


def test_feature_order_identical_between_training_dataframe_and_inference_vector() -> None:
    urls = [
        "https://github.com/fastapi/fastapi",
        "http://login-secure-update.example-verify.com/auth?id=123",
    ]
    df = extract_url_features_dataframe(urls, strict=True)

    assert tuple(df.columns) == URL_FEATURE_NAMES
    for idx, url in enumerate(urls):
        vec = extract_url_feature_vector(url, strict=True)
        assert vec == df.iloc[idx].tolist()


def test_batch_extraction_on_cleaned_mendeley_dataset() -> None:
    cleaned_csv = PROCESSED_DATA_DIR / "phishing_urls_cleaned.csv"
    if not cleaned_csv.exists():
        pytest.skip("Cleaned dataset not available in workspace")

    df = pd.read_csv(cleaned_csv, usecols=["url", "label"]).head(500)
    feat_df = extract_url_features_dataframe(df["url"], strict=False)

    assert feat_df.shape == (500, len(URL_FEATURE_NAMES))
    assert tuple(feat_df.columns) == URL_FEATURE_NAMES
    assert feat_df.isna().sum().sum() == 0
    assert (feat_df["url_length"] > 0).all()
