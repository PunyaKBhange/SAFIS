"""
Secure File Operations Engine.
Validates inputs, prevents path traversal, and enforces dynamic authorization.
"""
import os
import json
import csv
from utils.security_utils import SecurityUtils
from config.settings import Settings
from logs.logger import logger
from auth.access_control import AccessControl

class FileManager:
    def __init__(self, access_control: AccessControl, risk_engine):
        self.access_control = access_control
        self.risk_engine = risk_engine
        self.base_dir = Settings.SECURE_FILES_DIR

    def _enforce_access(self, token: str, action: str, resource: str):
        if not self.access_control.can_access(token, action, resource, self.risk_engine):
            raise PermissionError(f"Access denied to perform {action} on {resource}.")

    def write_file(self, token: str, filename: str, content: str):
        self._enforce_access(token, "WRITE", filename)
        safe_path = SecurityUtils.safe_path_join(self.base_dir, filename)
        
        try:
            with open(safe_path, 'w', encoding='utf-8') as f:
                f.write(content)
            logger.info(f"File {filename} successfully written.", extra={"action": "WRITE", "resource": filename})
        except Exception as e:
            logger.error(f"Error writing file {filename}: {e}")
            raise

    def read_file(self, token: str, filename: str) -> str:
        self._enforce_access(token, "READ", filename)
        safe_path = SecurityUtils.safe_path_join(self.base_dir, filename)
        
        if not os.path.exists(safe_path):
            raise FileNotFoundError(f"File {filename} does not exist.")
            
        try:
            with open(safe_path, 'r', encoding='utf-8') as f:
                content = f.read()
            logger.info(f"File {filename} successfully read.", extra={"action": "READ", "resource": filename})
            return content
        except Exception as e:
            logger.error(f"Error reading file {filename}: {e}")
            raise

    def process_csv(self, token: str, filename: str) -> list:
        """Example of a complex read operation"""
        self._enforce_access(token, "READ", filename)
        safe_path = SecurityUtils.safe_path_join(self.base_dir, filename)
        
        if not os.path.exists(safe_path):
            raise FileNotFoundError(f"File {filename} does not exist.")
            
        data = []
        try:
            with open(safe_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    data.append(row)
            logger.info(f"CSV {filename} successfully parsed.", extra={"action": "PROCESS_CSV", "resource": filename})
            return data
        except Exception as e:
            logger.error(f"Error processing CSV {filename}: {e}")
            raise
