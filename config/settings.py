"""
Configuration settings for the SAFIS system.
Handles environment variables and constant thresholds.
"""
import os
import json

class Settings:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    DATA_DIR = os.path.join(BASE_DIR, "data")
    DB_PATH = os.path.join(DATA_DIR, "safis.db")
    LOGS_DIR = os.path.join(BASE_DIR, "logs_data")
    MODELS_DIR = os.path.join(BASE_DIR, "models")
    REPORTS_DIR = os.path.join(BASE_DIR, "reports_output")
    VISUALIZATIONS_DIR = os.path.join(BASE_DIR, "visualizations_output")
    SECURE_FILES_DIR = os.path.join(BASE_DIR, "secure_files")

    # Security Thresholds
    MAX_LOGIN_ATTEMPTS = 5
    RISK_THRESHOLD_HIGH = 75.0
    RISK_THRESHOLD_CRITICAL = 90.0

    # ML Configuration
    ISOLATION_FOREST_CONTAMINATION = 0.05
    
    @classmethod
    def setup_directories(cls):
        """Ensure all required directories exist."""
        directories = [cls.DATA_DIR, cls.LOGS_DIR, cls.MODELS_DIR, 
                       cls.REPORTS_DIR, cls.VISUALIZATIONS_DIR, cls.SECURE_FILES_DIR]
        for directory in directories:
            os.makedirs(directory, exist_ok=True)

Settings.setup_directories()
