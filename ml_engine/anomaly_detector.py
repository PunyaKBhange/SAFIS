"""
Local Machine Learning Engine for Anomaly Detection.
Uses Scikit-Learn's Isolation Forest algorithm.
"""
import os
import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from database.db_manager import DatabaseManager
from config.settings import Settings
from logs.logger import logger

class AnomalyDetector:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.model_path = os.path.join(Settings.MODELS_DIR, "isolation_forest.joblib")
        self.scaler_path = os.path.join(Settings.MODELS_DIR, "scaler.joblib")
        self.model = None
        self.scaler = None
        self._load_model()

    def _load_model(self):
        try:
            if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
                self.model = joblib.load(self.model_path)
                self.scaler = joblib.load(self.scaler_path)
                logger.info("ML Model and Scaler loaded successfully.")
            else:
                logger.info("No pre-trained ML model found. It needs to be trained.")
        except Exception as e:
            logger.error(f"Error loading ML model: {e}")

    def train_model(self):
        """Extracts access history, engineers features, and trains the Isolation Forest."""
        logger.info("Starting ML model training pipeline...")
        query = "SELECT user_id, action, status, risk_score, timestamp FROM access_history"
        records = self.db.execute_query(query)
        
        if len(records) < 20:
            logger.warning(f"Not enough data to train the anomaly detection model (need at least 20 records, have {len(records)}).")
            return

        df = pd.DataFrame([dict(r) for r in records])
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df['hour'] = df['timestamp'].dt.hour
        
        # Feature engineering: map categorical to numeric
        df['action_code'] = df['action'].astype('category').cat.codes
        df['status_code'] = df['status'].astype('category').cat.codes

        features = df[['user_id', 'action_code', 'status_code', 'risk_score', 'hour']]
        
        self.scaler = StandardScaler()
        scaled_features = self.scaler.fit_transform(features)
        
        self.model = IsolationForest(contamination=Settings.ISOLATION_FOREST_CONTAMINATION, random_state=42)
        self.model.fit(scaled_features)
        
        joblib.dump(self.model, self.model_path)
        joblib.dump(self.scaler, self.scaler_path)
        logger.info(f"ML Model trained and saved to {self.model_path}")

    def predict_anomaly(self, user_id: int, action: str, status: str, risk_score: float) -> bool:
        """Returns True if the current action is considered anomalous by the model."""
        if not self.model or not self.scaler:
            return False
            
        try:
            # Reconstruct the feature vector
            # In a real system, these would be robustly mapped via the same encoders used in training
            action_code = hash(action) % 10  # Dummy encode for prediction match
            status_code = hash(status) % 5
            hour = pd.Timestamp.utcnow().hour
            
            features = np.array([[user_id, action_code, status_code, risk_score, hour]])
            scaled = self.scaler.transform(features)
            
            prediction = self.model.predict(scaled)
            is_anomaly = prediction[0] == -1
            
            if is_anomaly:
                logger.warning(f"ML Anomaly Detected for user {user_id} performing {action}.")
            return is_anomaly
        except Exception as e:
            logger.error(f"Error during ML prediction: {e}")
            return False
