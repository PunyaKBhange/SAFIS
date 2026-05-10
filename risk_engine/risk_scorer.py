"""
Adaptive Risk Scoring Engine.
Computes context-aware behavioral risk scores.
"""
from database.db_manager import DatabaseManager
from logs.logger import logger
from datetime import datetime, timedelta

class RiskEngine:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def calculate_risk(self, user_id: int, action: str, resource: str) -> float:
        """
        Calculates an adaptive risk score (0 to 100) based on historical behavior.
        Factors:
        - Recent failed logins (Base penalty: +20 per fail in last hour)
        - Action frequency (Rate limiting penalty: +5 for > 10 actions/min)
        - Time of day (Out of business hours: +15)
        - Resource sensitivity (High sensitivity: +10)
        """
        score = 0.0
        try:
            score += self._check_failed_logins(user_id)
            score += self._check_action_frequency(user_id, action)
            score += self._check_time_of_day()
            score += self._check_resource_sensitivity(resource)
            
            # Normalize to max 100
            score = min(score, 100.0)
            logger.debug(f"Computed risk score {score} for user {user_id} on {action} {resource}.")
            return score
        except Exception as e:
            logger.error(f"Error calculating risk score: {e}")
            return 100.0  # Fail closed (highest risk)

    def _check_failed_logins(self, user_id: int) -> float:
        # Penalize for recent failed logins in the last hour
        one_hour_ago = (datetime.utcnow() - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
        query = "SELECT COUNT(*) as count FROM access_history WHERE user_id = ? AND action = 'LOGIN' AND status = 'FAILED' AND timestamp > ?"
        result = self.db.execute_query(query, (user_id, one_hour_ago))
        fails = result[0]['count'] if result else 0
        return min(fails * 20.0, 60.0) # Max 60 penalty for fails

    def _check_action_frequency(self, user_id: int, action: str) -> float:
        # Check if user is spamming an action in the last minute
        one_min_ago = (datetime.utcnow() - timedelta(minutes=1)).strftime('%Y-%m-%d %H:%M:%S')
        query = "SELECT COUNT(*) as count FROM access_history WHERE user_id = ? AND action = ? AND timestamp > ?"
        result = self.db.execute_query(query, (user_id, action, one_min_ago))
        freq = result[0]['count'] if result else 0
        if freq > 10:
            return 20.0
        elif freq > 5:
            return 5.0
        return 0.0

    def _check_time_of_day(self) -> float:
        # Assuming business hours are 8 AM to 6 PM UTC
        current_hour = datetime.utcnow().hour
        if current_hour < 8 or current_hour > 18:
            return 15.0
        return 0.0

    def _check_resource_sensitivity(self, resource: str) -> float:
        # Dummy sensitivity check, in a real system we'd query metadata
        sensitive_keywords = ['password', 'finance', 'secret', 'confidential']
        if any(keyword in resource.lower() for keyword in sensitive_keywords):
            return 10.0
        return 0.0
