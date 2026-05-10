"""
Production-grade logging engine for SAFIS.
Implements structured logging with rotating files.
"""
import logging
import os
from logging.handlers import RotatingFileHandler
from datetime import datetime
import json
from config.settings import Settings

class JSONFormatter(logging.Formatter):
    """Custom formatter to output logs as JSON strings for structured logging."""
    def format(self, record):
        log_record = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "module": record.module,
            "message": record.getMessage(),
        }
        if hasattr(record, "user_id"):
            log_record["user_id"] = record.user_id
        if hasattr(record, "action"):
            log_record["action"] = record.action
            
        if record.exc_info:
            log_record["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_record)

class LoggerEngine:
    """Singleton Logger for the system."""
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(LoggerEngine, cls).__new__(cls)
            cls._instance._initialize()
        return cls._instance

    def _initialize(self):
        self.logger = logging.getLogger("SAFIS")
        self.logger.setLevel(logging.DEBUG)

        log_file = os.path.join(Settings.LOGS_DIR, "safis_system.log")
        # 5MB per file, max 5 files
        handler = RotatingFileHandler(log_file, maxBytes=5*1024*1024, backupCount=5)
        handler.setFormatter(JSONFormatter())
        
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_formatter = logging.Formatter('%(asctime)s - %(levelname)s - [%(module)s] - %(message)s')
        console_handler.setFormatter(console_formatter)

        self.logger.addHandler(handler)
        self.logger.addHandler(console_handler)

    def get_logger(self):
        return self.logger

logger = LoggerEngine().get_logger()
