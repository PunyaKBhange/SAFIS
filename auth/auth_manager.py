"""
Authentication Manager. Handles user registration, login, and secure sessions.
"""
from database.db_manager import DatabaseManager
from utils.security_utils import SecurityUtils
from logs.logger import logger

class AuthManager:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def register_user(self, username: str, password: str, role: str = "Viewer") -> int:
        hashed = SecurityUtils.hash_password(password)
        query = "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)"
        try:
            user_id = self.db.execute_query(query, (username, hashed, role))
            logger.info(f"User {username} registered.", extra={"user_id": user_id, "action": "REGISTER"})
            return user_id
        except Exception as e:
            logger.error(f"Registration failed for {username}: {e}")
            raise ValueError(f"Registration failed: {e}")

    def login(self, username: str, password: str, ip_address: str, device_info: str) -> str:
        query = "SELECT id, password_hash, is_locked FROM users WHERE username = ?"
        users = self.db.execute_query(query, (username,))
        
        if not users:
            logger.warning(f"Failed login attempt: user {username} not found.")
            raise ValueError("Invalid credentials.")
            
        user = users[0]
        if user['is_locked']:
            logger.warning(f"Login attempt on locked account {username}.")
            raise PermissionError("Account is locked.")
            
        if not SecurityUtils.verify_password(password, user['password_hash']):
            logger.warning(f"Invalid password for {username}.")
            self.db.execute_query(
                "INSERT INTO access_history (user_id, action, resource, status) VALUES (?, ?, ?, ?)",
                (user['id'], "LOGIN", "system", "FAILED")
            )
            raise ValueError("Invalid credentials.")
            
        token = SecurityUtils.generate_session_token()
        session_query = "INSERT INTO sessions (user_id, session_token, ip_address, device_info) VALUES (?, ?, ?, ?)"
        self.db.execute_query(session_query, (user['id'], token, ip_address, device_info))
        
        self.db.execute_query(
            "INSERT INTO access_history (user_id, action, resource, status) VALUES (?, ?, ?, ?)",
            (user['id'], "LOGIN", "system", "SUCCESS")
        )
        logger.info(f"User {username} logged in successfully.", extra={"user_id": user['id'], "action": "LOGIN"})
        return token
