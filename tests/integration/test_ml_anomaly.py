# tests/integration/test_ml_anomaly.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved
# Integration Tests for ML Anomaly Detection

import pytest
import numpy as np
from backend.models.anomaly_model import train_anomaly_model, predict_anomaly

def test_train_and_predict_anomaly():
    data = np.random.rand(100, 5)
    model = train_anomaly_model(data)
    predictions = predict_anomaly(model, data)
    assert isinstance(predictions, list)
    assert len(predictions) <= 100  # Anomalies subset