# backend/models/anomaly_model.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# ML Anomaly Detection Model – IsolationForest (Production)

from loguru import logger
from sklearn.ensemble import IsolationForest
import numpy as np
import os
import pickle


def train_anomaly_model(data: np.ndarray) -> IsolationForest:
    """Train an IsolationForest anomaly detection model."""
    logger.info(f"Training IsolationForest model | data shape: {data.shape}")
    contamination = min(0.1, max(0.01, 1.0 / len(data)))
    model = IsolationForest(contamination=contamination, random_state=42, n_jobs=-1)
    model.fit(data)
    logger.info("Model training complete")
    return model


def predict_anomaly(model: IsolationForest, input_data: np.ndarray) -> list:
    """Predict anomalies. Returns list of anomalous indices."""
    logger.info(f"Running anomaly prediction | input shape: {input_data.shape}")
    predictions = model.predict(input_data)
    anomalies = [int(i) for i, p in enumerate(predictions) if p == -1]
    logger.info(f"Anomaly detection complete | anomalies found: {len(anomalies)}")
    return anomalies


def save_model(model: IsolationForest, path: str = "models/anomaly_model.pkl"):
    """Persist trained model to disk."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        pickle.dump(model, f)
    logger.info(f"Model saved to: {path}")


def load_model(path: str = "models/anomaly_model.pkl") -> IsolationForest:
    """Load persisted model from disk."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Model file not found: {path}")
    with open(path, "rb") as f:
        model = pickle.load(f)
    logger.info(f"Model loaded from: {path}")
    return model
