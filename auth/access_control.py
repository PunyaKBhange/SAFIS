"""
Dynamic Access Control Engine.
Evaluates static role-based access control (RBAC) and dynamic risk scores.
"""
from database.db_manager import DatabaseManager
from logs.logger import logger
from datetime import datetime

class AccessControl:
    # Basic static mapping of roles to actions
    ROLE_PERMISSIONS = {
        "Admin": ["READ", "WRITE", "DELETE", "MANAGE_USERS", "VIEW_ANALYTICS"],
        "Analyst": ["READ", "VIEW_ANALYTICS"],
        "Auditor": ["READ", "VIEW_ANALYTICS"],
        "Researcher": ["READ", "WRITE"],
        "Viewer": ["READ"]
    }

    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def get_user_from_token(self, token: str) -> dict:
        query = """
            SELECT u.id, u.username, u.role, u.is_locked, s.ip_address, s.device_info 
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_token = ? AND s.is_active = 1
        """
        result = self.db.execute_query(query, (token,))
        if not result:
            raise PermissionError("Invalid or expired session.")
        return dict(result[0])

    def can_access(self, token: str, action: str, resource: str, risk_engine=None) -> bool:
        """
        Contextual authorization. Checks static role first, then dynamic risk.
        """
        try:
            user = self.get_user_from_token(token)
            
            if user['is_locked']:
                logger.warning(f"Access denied. Account locked.", extra={"user_id": user['id'], "action": action})
                return False

            if action not in self.ROLE_PERMISSIONS.get(user['role'], []):
                logger.warning(f"Access denied. Role {user['role']} lacks permission for {action}.", extra={"user_id": user['id'], "action": action})
                self._log_access(user['id'], action, resource, "DENIED", 0.0)
                return False

            # Dynamic Risk Assessment
            current_risk = 0.0
            if risk_engine:
                current_risk = risk_engine.calculate_risk(user['id'], action, resource)
                
                from config.settings import Settings
                if current_risk >= Settings.RISK_THRESHOLD_CRITICAL:
                    logger.critical(f"Autonomous restriction! Risk score {current_risk} exceeds critical threshold.", extra={"user_id": user['id']})
                    self.lock_account(user['id'])
                    self._log_access(user['id'], action, resource, "BLOCKED_CRITICAL_RISK", current_risk)
                    return False
                elif current_risk >= Settings.RISK_THRESHOLD_HIGH:
                    logger.warning(f"Access denied due to high risk score: {current_risk}.", extra={"user_id": user['id']})
                    self._log_access(user['id'], action, resource, "DENIED_HIGH_RISK", current_risk)
                    return False

            self._log_access(user['id'], action, resource, "GRANTED", current_risk)
            return True

        except Exception as e:
            logger.error(f"Access control error: {e}")
            return False

    def _log_access(self, user_id: int, action: str, resource: str, status: str, risk_score: float):
        query = "INSERT INTO access_history (user_id, action, resource, status, risk_score) VALUES (?, ?, ?, ?, ?)"
        self.db.execute_query(query, (user_id, action, resource, status, risk_score))

    def lock_account(self, user_id: int):
        query = "UPDATE users SET is_locked = 1 WHERE id = ?"
        self.db.execute_query(query, (user_id,))
        logger.warning(f"Account {user_id} has been securely locked out.", extra={"user_id": user_id, "action": "LOCK_ACCOUNT"})
