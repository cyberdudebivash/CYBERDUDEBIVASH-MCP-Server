# backend/models/anomaly_model.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved

import tensorflow as tf
from sklearn.ensemble import IsolationForest
import numpy as np

logger = loguru.logger

def train_anomaly_model(data: np.array) -> IsolationForest:
    logger.info("Training ML model")
    model = IsolationForest(contamination=0.1)
    model.fit(data)
    return model

def predict_anomaly(model: IsolationForest, input_data: np.array) -> list:
    logger.info("Running ML prediction")
    predictions = model.predict(input_data)
    anomalies = [i for i, p in enumerate(predictions) if p == -1]
    return anomalies

def load_tf_model():
    logger.info("Loading TensorFlow model")
    model = tf.keras.models.load_model('cyber_agent_model.h5')
    return model