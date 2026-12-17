"""Preprocessing helpers for URL classification datasets."""

from __future__ import annotations

import pandas as pd

from ai.url_detection.features import FEATURE_ORDER, extract_url_features, features_to_vector


def normalize_url(url: str) -> str:
    """Normalize whitespace and scheme casing in a URL string."""
    cleaned = url.strip()
    if not cleaned:
        return cleaned
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    return cleaned


def build_feature_dataframe(urls: list[str]) -> pd.DataFrame:
    """Build a feature DataFrame aligned with FEATURE_ORDER."""
    rows = [features_to_vector(extract_url_features(normalize_url(u)).features) for u in urls]
    return pd.DataFrame(rows, columns=FEATURE_ORDER)
