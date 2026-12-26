"""Pure-static URL feature extraction for training and real-time inference.

Security guarantee:
- Submitted URLs are parsed strictly as strings via urllib.parse and regex.
- Never performs DNS resolution, HTTP requests, socket connections, or execution.
- Maintains identical feature ordering (URL_FEATURE_NAMES) across training and inference.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import ipaddress
import math
import re
from typing import Iterable
from urllib.parse import parse_qs, urlparse

import pandas as pd

MAX_URL_LENGTH = 2048

URL_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "domain_hyphen_count",
    "digit_count",
    "digit_ratio",
    "is_https",
    "has_ip_address",
    "subdomain_count",
    "suspicious_char_count",
    "is_shortener",
    "at_symbol_count",
    "percent_encoding_count",
    "slash_count",
    "query_param_count",
    "double_slash_in_path",
    "has_punycode",
    "has_port",
    "https_token_in_domain_or_path",
    "suspicious_keyword_count",
    "url_entropy",
    "domain_entropy",
)

SUSPICIOUS_CHARACTERS: frozenset[str] = frozenset("@?=&%_~$!*,;")

SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "su.pr",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "rebrand.ly",
        "lnkd.in",
        "s.id",
        "v.gd",
        "cli.gs",
        "x.co",
        "u.to",
        "trib.al",
        "bl.ink",
    }
)

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "paypal",
    "webmail",
    "suspend",
    "billing",
    "auth",
    "wallet",
    "recover",
)

_HEX_IPV4_RE = re.compile(r"^(0x[0-9a-f]+)(\.0x[0-9a-f]+){3}$", re.IGNORECASE)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOSTNAME_CHAR_RE = re.compile(r"^[a-z0-9.\-_:]+$", re.IGNORECASE)


class InvalidURLError(ValueError):
    """Raised when a URL fails static syntax or safety validation."""


@dataclass(frozen=True)
class ParsedURL:
    """Validated, normalized static URL components."""

    normalized_url: str
    scheme: str
    hostname: str
    path: str
    query: str
    has_port: bool


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 6)


def is_ip_hostname(hostname: str) -> bool:
    """Return True if hostname is an IPv4, IPv6, decimal, or hex IP literal."""
    host = hostname.strip().strip("[]").lower()
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if host.isdigit():
        return True
    if _HEX_IPV4_RE.match(host):
        return True
    return False


def count_subdomains(hostname: str) -> int:
    """Estimate subdomain depth from a parsed hostname without DNS lookups."""
    host = hostname.strip().lower().strip(".")
    if not host or is_ip_hostname(host):
        return 0
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return 0
    return len(labels) - 2


def is_shortener_hostname(hostname: str) -> bool:
    """Check whether the hostname matches a known URL shortening service."""
    host = hostname.strip().lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return False
    if host in SHORTENER_DOMAINS:
        return True
    return any(host.endswith(f".{domain}") for domain in SHORTENER_DOMAINS)


def count_suspicious_characters(url: str) -> int:
    """Count characters commonly used in URL obfuscation and parameter smuggling."""
    return sum(1 for ch in url if ch in SUSPICIOUS_CHARACTERS)


def count_suspicious_keywords(url: str) -> int:
    """Count distinct phishing lure keywords occurring in the URL."""
    lowered = url.lower()
    return sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in lowered)


def parse_url_safely(raw_url: str, *, allow_path_spaces: bool = False) -> ParsedURL:
    """Validate and statically parse a URL string without performing any I/O."""
    if not isinstance(raw_url, str):
        raise InvalidURLError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise InvalidURLError("URL cannot be empty.")
    if len(cleaned) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise InvalidURLError("URL contains control characters.")
    if not allow_path_spaces and any(ch.isspace() for ch in cleaned):
        raise InvalidURLError("URL contains whitespace characters.")

    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        raise InvalidURLError("Malformed URL syntax.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidURLError("Only http:// and https:// URLs are supported.")

    raw_hostname = (parsed.hostname or "").strip().lower()
    if any(ch.isspace() for ch in (parsed.netloc or "")):
        raise InvalidURLError("Hostname contains whitespace characters.")

    if not raw_hostname or raw_hostname == "." or raw_hostname.endswith(".."):
        raise InvalidURLError("URL must include a valid hostname.")

    hostname = raw_hostname[:-1] if raw_hostname.endswith(".") else raw_hostname
    if not hostname:
        raise InvalidURLError("URL must include a valid hostname.")

    if not is_ip_hostname(hostname):
        if ".." in hostname or hostname.startswith("."):
            raise InvalidURLError("Hostname contains invalid dot placement.")
        if not _HOSTNAME_CHAR_RE.match(hostname):
            raise InvalidURLError("Hostname contains unsupported characters.")

    try:
        port_present = parsed.port is not None
    except ValueError as exc:
        raise InvalidURLError("URL specifies an invalid port number.") from exc

    return ParsedURL(
        normalized_url=cleaned,
        scheme=scheme,
        hostname=hostname,
        path=parsed.path or "",
        query=parsed.query or "",
        has_port=port_present,
    )


def _zero_feature_dict() -> dict[str, float]:
    return {name: 0.0 for name in URL_FEATURE_NAMES}


def extract_url_features(raw_url: str, *, strict: bool = True) -> dict[str, float]:
    """Extract ordered static lexical and structural features from a URL string.

    Args:
        raw_url: Submitted URL string.
        strict: When True, invalid URLs raise InvalidURLError. When False, invalid
            URLs safely return a zero-filled feature dictionary matching URL_FEATURE_NAMES
            and tolerate spaces in path/query of real-world captured URLs.
    """
    try:
        parsed = parse_url_safely(raw_url, allow_path_spaces=not strict)
    except InvalidURLError:
        if strict:
            raise
        return _zero_feature_dict()

    url = parsed.normalized_url
    host = parsed.hostname
    url_len = len(url)
    digit_count = sum(1 for ch in url if ch.isdigit())

    try:
        query_param_count = len(parse_qs(parsed.query, keep_blank_values=True))
    except ValueError:
        query_param_count = 0

    domain_and_path = f"{host}{parsed.path}".lower()

    features: dict[str, float] = {
        "url_length": float(url_len),
        "domain_length": float(len(host)),
        "path_length": float(len(parsed.path)),
        "query_length": float(len(parsed.query)),
        "dot_count": float(url.count(".")),
        "hyphen_count": float(url.count("-")),
        "domain_hyphen_count": float(host.count("-")),
        "digit_count": float(digit_count),
        "digit_ratio": round(digit_count / url_len, 6) if url_len > 0 else 0.0,
        "is_https": 1.0 if parsed.scheme == "https" else 0.0,
        "has_ip_address": 1.0 if is_ip_hostname(host) else 0.0,
        "subdomain_count": float(count_subdomains(host)),
        "suspicious_char_count": float(count_suspicious_characters(url)),
        "is_shortener": 1.0 if is_shortener_hostname(host) else 0.0,
        "at_symbol_count": float(url.count("@")),
        "percent_encoding_count": float(url.count("%")),
        "slash_count": float(url.count("/")),
        "query_param_count": float(query_param_count),
        "double_slash_in_path": 1.0 if "//" in parsed.path else 0.0,
        "has_punycode": 1.0 if "xn--" in host else 0.0,
        "has_port": 1.0 if parsed.has_port else 0.0,
        "https_token_in_domain_or_path": 1.0 if "https" in domain_and_path else 0.0,
        "suspicious_keyword_count": float(count_suspicious_keywords(url)),
        "url_entropy": shannon_entropy(url),
        "domain_entropy": shannon_entropy(host),
    }

    # Guarantee canonical feature order matches URL_FEATURE_NAMES identically
    return {name: features[name] for name in URL_FEATURE_NAMES}


def extract_url_feature_vector(raw_url: str, *, strict: bool = True) -> list[float]:
    """Return extracted features as an ordered list aligned to URL_FEATURE_NAMES."""
    feature_map = extract_url_features(raw_url, strict=strict)
    return [feature_map[name] for name in URL_FEATURE_NAMES]


def extract_url_features_dataframe(
    urls: Iterable[str],
    *,
    strict: bool = False,
) -> pd.DataFrame:
    """Batch-extract static URL features into a DataFrame with canonical column ordering."""
    rows = [extract_url_feature_vector(url, strict=strict) for url in urls]
    return pd.DataFrame(rows, columns=list(URL_FEATURE_NAMES))
