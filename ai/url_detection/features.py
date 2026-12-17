"""Lexical, structural, and reputation feature extraction for URL detection."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from urllib.parse import urlparse

import tldextract

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "account", "update", "secure", "banking",
    "confirm", "password", "credential", "wallet", "seedphrase", "reset",
    "unlock", "billing", "suspend", "suspended", "urgent", "webscr", "sso",
    "auth", "token", "payroll", "invoice", "admin", "gate",
    "malware", "phish", "phishing", "exploit", "ransomware", "trojan",
    "virus", "keylogger", "spyware", "botnet", "dropper",
}

HIGH_RISK_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "top", "pw", "click", "buzz",
    "vip", "ru", "work", "loan", "club", "icu",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
}

BRAND_IMPERSONATION_TOKENS = {
    "paypal", "paypa1", "microsoft", "micros0ft", "office365", "appleid",
    "google", "g00gle", "amazon", "amaz0n", "netflix", "chase", "bankofamerica",
    "dhl", "dropbox",
}


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def is_ip_host(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 literal."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


@dataclass
class URLFeatureResult:
    """Extracted numeric feature vector and human-readable security signals."""

    features: dict[str, float]
    reasons: list[str]


FEATURE_ORDER = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "question_count",
    "equal_count",
    "at_count",
    "digit_count",
    "special_char_count",
    "subdomain_count",
    "has_ip_address",
    "is_https",
    "has_http_in_query_or_path",
    "suspicious_keyword_count",
    "high_risk_tld",
    "is_shortener",
    "brand_impersonation",
    "entropy",
    "digit_ratio",
]


def extract_url_features(url: str) -> URLFeatureResult:
    """Extract numeric ML features and explainable threat indicators from a URL."""
    raw = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = f"http://{raw}"

    parsed = urlparse(raw)
    host = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    ext = _EXTRACTOR(raw)

    subdomain_parts = [p for p in ext.subdomain.split(".") if p and p != "www"]
    tld = ext.suffix.lower().split(".")[-1] if ext.suffix else ""
    lowered = raw.lower()

    reasons: list[str] = []

    ip_flag = is_ip_host(host)
    if ip_flag:
        reasons.append("Raw IP address used instead of domain name")

    https_flag = parsed.scheme.lower() == "https"
    if not https_flag:
        reasons.append("Unencrypted HTTP transport (no TLS)")

    kw_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered]
    if kw_hits:
        reasons.append(f"Credential/phishing keywords detected: {', '.join(sorted(kw_hits)[:5])}")

    high_risk_tld = tld in HIGH_RISK_TLDS
    if high_risk_tld:
        reasons.append(f"High-risk or abused top-level domain (.{tld})")

    shortener_flag = f"{ext.domain}.{ext.suffix}".lower() in SHORTENER_DOMAINS
    if shortener_flag:
        reasons.append("URL shortener obscures final destination")

    domain_full = f"{ext.subdomain}.{ext.domain}".lower()
    brand_hit = any(
        b in domain_full and not domain_full.endswith(f".{b}") and ext.domain.lower() != b
        for b in BRAND_IMPERSONATION_TOKENS
    ) or any(typo in domain_full for typo in ("paypa1", "micros0ft", "g00gle", "amaz0n", "office365-"))
    if brand_hit:
        reasons.append("Potential brand impersonation or typosquatting in domain")

    redirect_in_url = "http://" in path.lower() or "https://" in path.lower() or "redirect=" in query.lower()
    if redirect_in_url:
        reasons.append("Embedded redirect URL detected in path or query")

    if len(subdomain_parts) >= 2:
        reasons.append(f"Excessive subdomain nesting ({len(subdomain_parts)} levels)")

    special_chars = sum(1 for c in raw if not c.isalnum())
    digits = sum(1 for c in raw if c.isdigit())
    entropy = round(shannon_entropy(raw), 4)
    if entropy >= 4.35:
        reasons.append("High URL character entropy (obfuscation or random token)")

    if len(raw) > 75:
        reasons.append("Unusually long URL structure")

    features = {
        "url_length": float(len(raw)),
        "domain_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "dot_count": float(raw.count(".")),
        "hyphen_count": float(raw.count("-")),
        "underscore_count": float(raw.count("_")),
        "slash_count": float(raw.count("/")),
        "question_count": float(raw.count("?")),
        "equal_count": float(raw.count("=")),
        "at_count": float(raw.count("@")),
        "digit_count": float(digits),
        "special_char_count": float(special_chars),
        "subdomain_count": float(len(subdomain_parts)),
        "has_ip_address": float(int(ip_flag)),
        "is_https": float(int(https_flag)),
        "has_http_in_query_or_path": float(int(redirect_in_url)),
        "suspicious_keyword_count": float(len(kw_hits)),
        "high_risk_tld": float(int(high_risk_tld)),
        "is_shortener": float(int(shortener_flag)),
        "brand_impersonation": float(int(brand_hit)),
        "entropy": entropy,
        "digit_ratio": round(digits / max(len(raw), 1), 4),
    }

    return URLFeatureResult(features=features, reasons=reasons)


def features_to_vector(feature_dict: dict[str, float]) -> list[float]:
    """Convert extracted feature dict into an ordered numeric list."""
    return [feature_dict[name] for name in FEATURE_ORDER]
