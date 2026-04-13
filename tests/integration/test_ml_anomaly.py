# tests/integration/test_ml_anomaly.py
# © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved
# Integration Tests – ML Anomaly Detection

import pytest
import numpy as np
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

from models.anomaly_model import train_anomaly_model, predict_anomaly, save_model, load_model


def test_train_returns_model():
    data = np.random.rand(100, 5)
    model = train_anomaly_model(data)
    assert model is not None


def test_predict_returns_list():
    data = np.random.rand(100, 5)
    model = train_anomaly_model(data)
    result = predict_anomaly(model, data)
    assert isinstance(result, list)


def test_anomaly_indices_in_range():
    data = np.random.rand(100, 5)
    model = train_anomaly_model(data)
    result = predict_anomaly(model, data)
    assert all(0 <= idx < 100 for idx in result)


def test_anomaly_count_is_reasonable():
    """Anomaly count should be roughly contamination * n_samples."""
    data = np.random.rand(200, 5)
    model = train_anomaly_model(data)
    result = predict_anomaly(model, data)
    # contamination=0.01 (1/200), so at most a few anomalies detected
    assert len(result) <= 50  # sanity upper bound


def test_model_save_and_load(tmp_path):
    data = np.random.rand(50, 3)
    model = train_anomaly_model(data)
    save_path = str(tmp_path / "test_model.pkl")
    save_model(model, save_path)
    loaded = load_model(save_path)
    assert loaded is not None
    result = predict_anomaly(loaded, data)
    assert isinstance(result, list)


def test_mcp_engine_anomaly_detection():
    """Test anomaly detection via MCPEngine dispatch."""
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
    os.environ.setdefault("DB_URL", "sqlite:///:memory:")
    from mcp_engine import MCPEngine
    mcp = MCPEngine()
    logs = ["short log", "x" * 50, "y" * 100, "normal entry", "z" * 800]
    result = mcp.execute("anomaly_detection", {"logs": logs})
    assert "total_logs" in result
    assert result["total_logs"] == 5
    assert isinstance(result["anomaly_indices"], list)
