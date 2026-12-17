"""Lightweight MLP Autoencoder reconstruction-error anomaly detector using scikit-learn."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler


class TabularAutoencoder:
    """Bottleneck MLP autoencoder measuring reconstruction MSE for anomaly scoring."""

    def __init__(self, hidden_dim: int = 3) -> None:
        self.scaler = StandardScaler()
        self.model = MLPRegressor(
            hidden_layer_sizes=(8, hidden_dim, 8),
            activation="relu",
            max_iter=400,
            random_state=42,
        )
        self.threshold: float = 1.0

    def fit(self, X: pd.DataFrame) -> "TabularAutoencoder":
        scaled = self.scaler.fit_transform(X)
        self.model.fit(scaled, scaled)
        recon = self.model.predict(scaled)
        errors = np.mean((scaled - recon) ** 2, axis=1)
        self.threshold = float(np.percentile(errors, 85)) if len(errors) else 1.0
        return self

    def reconstruction_error(self, X: pd.DataFrame) -> np.ndarray:
        scaled = self.scaler.transform(X)
        recon = self.model.predict(scaled)
        return np.mean((scaled - recon) ** 2, axis=1)
