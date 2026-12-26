"""Pure-static email text cleaning, preprocessing, and structural feature extraction.

Security guarantees:
- Operates strictly on plain-text strings and raw header snippets.
- Never renders HTML in a browser engine, never visits embedded URLs, and never
  parses or executes email attachments.
"""

from __future__ import annotations

import html
import re
from typing import Iterable
from urllib.parse import urlparse

import pandas as pd

MAX_SUBJECT_LENGTH = 500
MAX_SENDER_LENGTH = 320
MIN_BODY_LENGTH = 10
MAX_BODY_LENGTH = 25000

EMAIL_STRUCTURAL_FEATURE_NAMES: tuple[str, ...] = (
    "char_count",
    "word_count",
    "uppercase_ratio",
    "digit_count",
    "exclamation_count",
    "question_count",
    "currency_symbol_count",
    "embedded_url_count",
    "has_ip_url",
    "urgency_keyword_count",
    "credential_keyword_count",
    "financial_keyword_count",
)

URGENCY_KEYWORDS: tuple[str, ...] = (
    "urgent",
    "immediately",
    "action required",
    "suspended",
    "suspend",
    "expire",
    "expired",
    "24 hours",
    "48 hours",
    "final notice",
    "limited time",
    "act now",
    "unauthorized",
    "unusual activity",
)

CREDENTIAL_KEYWORDS: tuple[str, ...] = (
    "password",
    "verify",
    "verification",
    "login",
    "sign in",
    "signin",
    "account",
    "credential",
    "confirm",
    "security code",
    "otp",
    "ssn",
    "reset",
)

FINANCIAL_KEYWORDS: tuple[str, ...] = (
    "bank",
    "paypal",
    "invoice",
    "payment",
    "wire transfer",
    "billing",
    "refund",
    "credit card",
    "tax",
    "bitcoin",
    "wallet",
    "prize",
    "winner",
    "lottery",
)

_HTML_SCRIPT_STYLE_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+", re.IGNORECASE)
_EMAIL_ADDR_RE = re.compile(r"\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b", re.IGNORECASE)
_IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_CURRENCY_RE = re.compile(r"[$€£¥₹]")
_NON_WORD_SPACE_RE = re.compile(r"[^a-z0-9_\s]")
_MULTI_SPACE_RE = re.compile(r"\s+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class InvalidEmailInputError(ValueError):
    """Raised when submitted email text fails static safety or length validation."""


def validate_email_payload(
    *,
    subject: str,
    body: str,
    sender: str | None = None,
) -> tuple[str, str | None, str]:
    """Validate and normalize plain-text email fields without executing content."""
    if not isinstance(subject, str) or not isinstance(body, str):
        raise InvalidEmailInputError("Subject and body must be plain text strings.")

    if _CONTROL_CHAR_RE.search(subject) or _CONTROL_CHAR_RE.search(body):
        raise InvalidEmailInputError("Email input contains unsupported binary or control bytes.")

    clean_subject = " ".join(subject.strip().split())
    if not clean_subject:
        raise InvalidEmailInputError("Email subject cannot be empty.")
    if len(clean_subject) > MAX_SUBJECT_LENGTH:
        raise InvalidEmailInputError(
            f"Email subject exceeds maximum length of {MAX_SUBJECT_LENGTH} characters."
        )

    clean_body = body.strip()
    if len(clean_body) < MIN_BODY_LENGTH:
        raise InvalidEmailInputError(
            f"Email body must contain at least {MIN_BODY_LENGTH} characters."
        )
    if len(clean_body) > MAX_BODY_LENGTH:
        raise InvalidEmailInputError(
            f"Email body exceeds maximum length of {MAX_BODY_LENGTH} characters."
        )

    clean_sender: str | None = None
    if sender is not None and sender.strip():
        if _CONTROL_CHAR_RE.search(sender):
            raise InvalidEmailInputError("Sender field contains unsupported control characters.")
        clean_sender = sender.strip().lower()
        if len(clean_sender) > MAX_SENDER_LENGTH:
            raise InvalidEmailInputError(
                f"Sender exceeds maximum length of {MAX_SENDER_LENGTH} characters."
            )

    return clean_subject, clean_sender, clean_body


def clean_email_text(raw_text: str) -> str:
    """Safely strip HTML/scripts as plain text and normalize whitespace without execution."""
    if not isinstance(raw_text, str):
        return ""
    text = html.unescape(raw_text)
    text = _HTML_SCRIPT_STYLE_RE.sub(" ", text)
    text = _HTML_TAG_RE.sub(" ", text)
    text = _CONTROL_CHAR_RE.sub(" ", text)
    text = _MULTI_SPACE_RE.sub(" ", text).strip()
    return text


def preprocess_email_text(raw_text: str) -> str:
    """Normalize cleaned email text into TF-IDF-ready tokens."""
    cleaned = clean_email_text(raw_text).lower()
    if not cleaned:
        return ""
    cleaned = _URL_RE.sub(" url_token ", cleaned)
    cleaned = _EMAIL_ADDR_RE.sub(" email_token ", cleaned)
    cleaned = _NON_WORD_SPACE_RE.sub(" ", cleaned)
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def combine_email_fields(subject: str, sender: str | None, body: str) -> str:
    """Combine subject, optional sender, and body into a unified plain-text document."""
    parts = [subject.strip()]
    if sender and sender.strip():
        parts.append(sender.strip())
    parts.append(body.strip())
    return "\n".join(part for part in parts if part)


def _contains_ip_url(urls: list[str]) -> bool:
    for url in urls:
        candidate = url if url.lower().startswith(("http://", "https://")) else f"http://{url}"
        try:
            host = (urlparse(candidate).hostname or "").strip()
        except ValueError:
            continue
        if _IPV4_HOST_RE.match(host):
            return True
    return False


def extract_email_structural_features(raw_text: str) -> dict[str, float]:
    """Extract canonical static structural and social-engineering features from email text."""
    cleaned = clean_email_text(raw_text)
    lowered = cleaned.lower()

    char_count = len(cleaned)
    words = cleaned.split()
    letters = [ch for ch in cleaned if ch.isalpha()]
    uppercase_count = sum(1 for ch in letters if ch.isupper())
    digit_count = sum(1 for ch in cleaned if ch.isdigit())
    urls = _URL_RE.findall(cleaned)

    features: dict[str, float] = {
        "char_count": float(char_count),
        "word_count": float(len(words)),
        "uppercase_ratio": round(uppercase_count / len(letters), 6) if letters else 0.0,
        "digit_count": float(digit_count),
        "exclamation_count": float(cleaned.count("!")),
        "question_count": float(cleaned.count("?")),
        "currency_symbol_count": float(len(_CURRENCY_RE.findall(cleaned))),
        "embedded_url_count": float(len(urls)),
        "has_ip_url": 1.0 if _contains_ip_url(urls) else 0.0,
        "urgency_keyword_count": float(sum(1 for kw in URGENCY_KEYWORDS if kw in lowered)),
        "credential_keyword_count": float(sum(1 for kw in CREDENTIAL_KEYWORDS if kw in lowered)),
        "financial_keyword_count": float(sum(1 for kw in FINANCIAL_KEYWORDS if kw in lowered)),
    }
    return {name: features[name] for name in EMAIL_STRUCTURAL_FEATURE_NAMES}


def extract_email_structural_dataframe(texts: Iterable[str]) -> pd.DataFrame:
    """Batch-extract structural email features in canonical column order."""
    rows = []
    for text in texts:
        feats = extract_email_structural_features(text)
        rows.append([feats[col] for col in EMAIL_STRUCTURAL_FEATURE_NAMES])
    return pd.DataFrame(rows, columns=list(EMAIL_STRUCTURAL_FEATURE_NAMES))
