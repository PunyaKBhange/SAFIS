"""
Security utilities including hashing, path validation, and sanitization.
"""
import hashlib
import os
import secrets
from config.settings import Settings

class SecurityUtils:
    @staticmethod
    def hash_password(password: str, salt: str = None) -> str:
        """Secure password hashing using SHA-256 (in real prod, use Argon2 or bcrypt)."""
        if not salt:
            salt = secrets.token_hex(16)
        salted = password + salt
        hashed = hashlib.sha256(salted.encode()).hexdigest()
        return f"{salt}${hashed}"

    @staticmethod
    def verify_password(password: str, hashed_string: str) -> bool:
        """Verifies a password against the stored hash."""
        try:
            salt, hash_val = hashed_string.split('$')
            return SecurityUtils.hash_password(password, salt) == hashed_string
        except ValueError:
            return False

    @staticmethod
    def generate_session_token() -> str:
        """Generates a secure random session token."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def safe_path_join(base_dir: str, file_name: str) -> str:
        """Prevents Directory Traversal Attacks."""
        target_path = os.path.abspath(os.path.join(base_dir, file_name))
        if not target_path.startswith(os.path.abspath(base_dir)):
            raise ValueError("Path traversal attempt detected!")
        return target_path
