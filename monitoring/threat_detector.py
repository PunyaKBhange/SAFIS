"""
Real-time Threat Detection.
Integrates ML engine alerts with database persistence for threats.
"""
from database.db_manager import DatabaseManager
from ml_engine.anomaly_detector import AnomalyDetector
from logs.logger import logger

class ThreatDetector:
    def __init__(self, db_manager: DatabaseManager, anomaly_detector: AnomalyDetector):
        self.db = db_manager
        self.ml_engine = anomaly_detector

    def analyze_event(self, user_id: int, action: str, resource: str, status: str, risk_score: float):
        """Analyzes an event in real-time, escalating threats if ML anomaly detected."""
        is_anomaly = self.ml_engine.predict_anomaly(user_id, action, status, risk_score)
        
        if is_anomaly or risk_score >= 80.0:
            threat_type = "ML_ANOMALY" if is_anomaly else "HIGH_RISK_BEHAVIOR"
            severity = "CRITICAL" if risk_score > 90.0 else "HIGH"
            
            query = "INSERT INTO threats (user_id, threat_type, severity, details) VALUES (?, ?, ?, ?)"
            details = f"Action: {action}, Resource: {resource}, Risk: {risk_score}"
            self.db.execute_query(query, (user_id, threat_type, severity, details))
            
            logger.critical(f"Threat escalated! User: {user_id}, Type: {threat_type}, Severity: {severity}")
