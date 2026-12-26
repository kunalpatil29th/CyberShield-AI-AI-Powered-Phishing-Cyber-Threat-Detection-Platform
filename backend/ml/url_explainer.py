"""SHAP Explainable AI module for static phishing URL predictions.

Key properties:
- Uses shap.TreeExplainer compatible with XGBClassifier (log-odds margin SHAP) and
  RandomForestClassifier (probability-space SHAP).
- Verifies exact SHAP additivity against the trained model's predicted probability.
- Produces structured positive/negative contributions and plain-English explanations
  for ordinary users without claiming feature importance as proof of maliciousness.
- Strictly static: never fetches, resolves, or executes any URL.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any

import numpy as np
import pandas as pd
import shap

from ml.url_features import URL_FEATURE_NAMES, extract_url_features, parse_url_safely

EXPLANATION_DISCLAIMER = (
    "These factors explain why the machine learning model estimated this risk level based on "
    "static URL text patterns. Individual URL characteristics are statistical risk indicators, "
    "not definitive proof that a website is malicious or safe."
)

FEATURE_DISPLAY_NAMES: dict[str, str] = {
    "url_length": "Total URL Length",
    "domain_length": "Domain Name Length",
    "path_length": "Web Path Length",
    "query_length": "Query Parameters Length",
    "dot_count": "Number of Dots",
    "hyphen_count": "Total Hyphens",
    "domain_hyphen_count": "Hyphens in Domain Name",
    "digit_count": "Number of Digits",
    "digit_ratio": "Proportion of Digits in URL",
    "is_https": "Uses HTTPS Encryption",
    "has_ip_address": "Raw IP Address Instead of Domain",
    "subdomain_count": "Subdomain Depth",
    "suspicious_char_count": "Special / Obfuscation Characters",
    "is_shortener": "Known URL Shortener Service",
    "at_symbol_count": "'@' Symbol in URL",
    "percent_encoding_count": "Percent-Encoded Characters (%)",
    "slash_count": "Path Segments ('/' Count)",
    "query_param_count": "Number of Query Parameters",
    "double_slash_in_path": "Extra '//' Redirect Pattern in Path",
    "has_punycode": "Punycode ('xn--') Internationalized Domain",
    "has_port": "Explicit Port Number",
    "https_token_in_domain_or_path": "'https' Text Inside Domain or Path",
    "suspicious_keyword_count": "Sensitive Account/Security Keywords",
    "url_entropy": "URL Character Randomness (Entropy)",
    "domain_entropy": "Domain Character Randomness (Entropy)",
}


@dataclass(frozen=True)
class FeatureContribution:
    """Single URL feature's SHAP attribution and readable user explanation."""

    feature: str
    label: str
    value: float
    shap_value: float
    abs_shap_value: float
    direction: str
    explanation: str


@dataclass(frozen=True)
class URLExplanationResult:
    """Complete structured SHAP explanation for one URL prediction."""

    url: str
    model_name: str
    predicted_label: str
    phishing_probability: float
    legitimate_probability: float
    base_value: float
    base_probability: float
    predicted_log_odds: float
    shap_additivity_error: float
    summary: str
    disclaimer: str
    top_features: list[FeatureContribution]
    positive_contributions: list[FeatureContribution]
    negative_contributions: list[FeatureContribution]
    all_contributions: list[FeatureContribution]

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a JSON-compatible dictionary."""
        return {
            "url": self.url,
            "model_name": self.model_name,
            "predicted_label": self.predicted_label,
            "phishing_probability": self.phishing_probability,
            "legitimate_probability": self.legitimate_probability,
            "base_value": self.base_value,
            "base_probability": self.base_probability,
            "predicted_log_odds": self.predicted_log_odds,
            "shap_additivity_error": self.shap_additivity_error,
            "summary": self.summary,
            "disclaimer": self.disclaimer,
            "top_features": [asdict(item) for item in self.top_features],
            "positive_contributions": [asdict(item) for item in self.positive_contributions],
            "negative_contributions": [asdict(item) for item in self.negative_contributions],
            "all_contributions": [asdict(item) for item in self.all_contributions],
        }


def _sigmoid(log_odds: float) -> float:
    if log_odds >= 0:
        z = math.exp(-log_odds)
        return 1.0 / (1.0 + z)
    z = math.exp(log_odds)
    return z / (1.0 + z)


def _describe_feature_for_user(
    feature: str,
    value: float,
    shap_value: float,
) -> str:
    """Generate a plain-English sentence explaining one feature's contribution."""
    impact_phrase = (
        "increased the model's risk estimate"
        if shap_value > 0
        else "reduced the model's risk estimate"
        if shap_value < 0
        else "had negligible effect on the estimate"
    )

    if feature == "is_https":
        if value >= 1.0:
            return f"The URL uses HTTPS (https://), which {impact_phrase} (note: HTTPS alone does not prove a site is safe)."
        return f"The URL uses unencrypted HTTP rather than HTTPS, which {impact_phrase}."

    if feature == "has_ip_address":
        if value >= 1.0:
            return f"The link uses a numeric IP address instead of a domain name, a pattern that {impact_phrase}."
        return f"The link uses a standard domain name rather than a raw IP address, which {impact_phrase}."

    if feature == "is_shortener":
        if value >= 1.0:
            return f"The domain belongs to a URL shortener that hides the final destination, which {impact_phrase}."
        return f"The URL does not use a known link shortener, which {impact_phrase}."

    if feature == "suspicious_keyword_count":
        count = int(round(value))
        if count > 0:
            return f"The URL contains {count} sensitive word(s) (such as login, verify, or account), which {impact_phrase}."
        return f"No common account-lure keywords were detected in the URL text, which {impact_phrase}."

    if feature == "has_punycode":
        if value >= 1.0:
            return f"The domain uses Punycode ('xn--') encoding often seen in lookalike domains, which {impact_phrase}."
        return f"The domain does not use Punycode encoding, which {impact_phrase}."

    if feature == "at_symbol_count":
        count = int(round(value))
        if count > 0:
            return f"The URL contains '@' ({count} time(s)), which can obscure the true destination and {impact_phrase}."
        return f"No '@' symbol was found in the URL, which {impact_phrase}."

    if feature == "url_length":
        return f"The URL has {int(round(value))} characters, and this length pattern {impact_phrase}."

    if feature == "domain_length":
        return f"The domain name is {int(round(value))} characters long, which {impact_phrase}."

    if feature == "path_length":
        return f"The web path portion is {int(round(value))} characters long, which {impact_phrase}."

    if feature == "query_length":
        return f"The query string is {int(round(value))} characters long, which {impact_phrase}."

    if feature == "subdomain_count":
        count = int(round(value))
        return f"The address has {count} subdomain level(s) before the main domain, which {impact_phrase}."

    if feature == "digit_count":
        return f"The URL contains {int(round(value))} digit(s), which {impact_phrase}."

    if feature == "digit_ratio":
        pct = round(value * 100.0, 1)
        return f"Digits make up {pct}% of the URL characters, which {impact_phrase}."

    if feature == "url_entropy":
        return f"The overall URL text randomness score is {value:.2f}, which {impact_phrase}."

    if feature == "domain_entropy":
        return f"The domain name randomness score is {value:.2f}, which {impact_phrase}."

    if feature == "suspicious_char_count":
        return f"The URL contains {int(round(value))} special/parameter symbol(s), which {impact_phrase}."

    label = FEATURE_DISPLAY_NAMES.get(feature, feature.replace("_", " "))
    formatted_val = int(round(value)) if abs(value - round(value)) < 1e-6 else round(value, 3)
    return f"{label} ({formatted_val}) {impact_phrase}."


def _build_user_summary(
    *,
    phishing_probability: float,
    positive_contributions: list[FeatureContribution],
    negative_contributions: list[FeatureContribution],
) -> str:
    """Compose a plain-English summary explaining why the model scored the URL this way."""
    risk_pct = round(phishing_probability * 100.0, 1)
    if phishing_probability >= 0.70:
        band_text = f"high phishing risk ({risk_pct}%)"
    elif phishing_probability >= 0.40:
        band_text = f"moderate/suspicious risk ({risk_pct}%)"
    else:
        band_text = f"low phishing risk ({risk_pct}%)"

    parts = [f"The model estimated a {band_text} for this URL."]

    if positive_contributions:
        top_pos = ", ".join(item.label.lower() for item in positive_contributions[:3])
        parts.append(f"The strongest signals raising the risk score were: {top_pos}.")

    if negative_contributions:
        top_neg = ", ".join(item.label.lower() for item in negative_contributions[:2])
        parts.append(f"Factors lowering the risk estimate included: {top_neg}.")

    parts.append(
        "Treat this score as an automated indicator only and verify the site independently before entering sensitive details."
    )
    return " ".join(parts)


class URLShapExplainer:
    """Computes consistent SHAP explanations for the trained phishing URL model."""

    def __init__(
        self,
        model: Any,
        *,
        feature_names: tuple[str, ...] = URL_FEATURE_NAMES,
        model_name: str = "XGBClassifier",
    ) -> None:
        self.model = model
        self.feature_names = tuple(feature_names)
        self.model_name = model_name
        self.explainer = shap.TreeExplainer(model)

    def explain_features(
        self,
        *,
        normalized_url: str,
        features: dict[str, float],
        top_n: int = 8,
    ) -> URLExplanationResult:
        """Generate SHAP attributions for an already-extracted canonical feature dict."""
        ordered_vector = [float(features[name]) for name in self.feature_names]
        frame = pd.DataFrame([ordered_vector], columns=list(self.feature_names))

        probs = self.model.predict_proba(frame)[0]
        legit_prob = round(float(probs[0]), 6)
        phish_prob = round(float(probs[1]), 6)
        predicted_label = "phishing" if phish_prob >= 0.50 else "legitimate"

        raw_shap = self.explainer.shap_values(frame)
        raw_expected = self.explainer.expected_value

        shap_arr = np.asarray(raw_shap)
        if shap_arr.ndim == 3:
            # Binary RandomForest returns (n_samples, n_features, 2) in probability space
            shap_values = shap_arr[0, :, 1].astype(float)
            base_val = float(np.asarray(raw_expected).reshape(-1)[1])
            predicted_margin = base_val + float(shap_values.sum())
            base_prob = float(np.clip(base_val, 0.0, 1.0))
            additivity_err = abs(predicted_margin - float(probs[1]))
        else:
            # XGBClassifier returns (n_samples, n_features) in log-odds margin space
            shap_values = shap_arr[0].astype(float)
            base_val = float(np.asarray(raw_expected).reshape(-1)[0])
            predicted_margin = base_val + float(shap_values.sum())
            base_prob = _sigmoid(base_val)
            additivity_err = abs(_sigmoid(predicted_margin) - float(probs[1]))

        contributions: list[FeatureContribution] = []
        for name, val, sval in zip(self.feature_names, ordered_vector, shap_values):
            rounded_sval = round(float(sval), 6)
            direction = (
                "increases_risk"
                if rounded_sval > 0
                else "decreases_risk"
                if rounded_sval < 0
                else "neutral"
            )
            contributions.append(
                FeatureContribution(
                    feature=name,
                    label=FEATURE_DISPLAY_NAMES.get(name, name),
                    value=round(float(val), 6),
                    shap_value=rounded_sval,
                    abs_shap_value=round(abs(float(sval)), 6),
                    direction=direction,
                    explanation=_describe_feature_for_user(name, float(val), rounded_sval),
                )
            )

        sorted_by_abs = sorted(contributions, key=lambda c: c.abs_shap_value, reverse=True)
        positive_contribs = sorted(
            [c for c in contributions if c.shap_value > 0],
            key=lambda c: c.shap_value,
            reverse=True,
        )
        negative_contribs = sorted(
            [c for c in contributions if c.shap_value < 0],
            key=lambda c: c.shap_value,
        )

        summary = _build_user_summary(
            phishing_probability=phish_prob,
            positive_contributions=positive_contribs,
            negative_contributions=negative_contribs,
        )

        return URLExplanationResult(
            url=normalized_url,
            model_name=self.model_name,
            predicted_label=predicted_label,
            phishing_probability=phish_prob,
            legitimate_probability=legit_prob,
            base_value=round(base_val, 6),
            base_probability=round(base_prob, 6),
            predicted_log_odds=round(predicted_margin, 6),
            shap_additivity_error=round(float(additivity_err), 8),
            summary=summary,
            disclaimer=EXPLANATION_DISCLAIMER,
            top_features=sorted_by_abs[: max(1, top_n)],
            positive_contributions=positive_contribs,
            negative_contributions=negative_contribs,
            all_contributions=sorted_by_abs,
        )

    def explain_url(self, raw_url: str, *, top_n: int = 8) -> URLExplanationResult:
        """Validate URL statically, extract features, and compute SHAP explanation."""
        parsed = parse_url_safely(raw_url)
        features = extract_url_features(parsed.normalized_url, strict=True)
        return self.explain_features(
            normalized_url=parsed.normalized_url,
            features=features,
            top_n=top_n,
        )
