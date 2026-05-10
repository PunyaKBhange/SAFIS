"""
Generates structured Excel and CSV reports.
"""
import os
import pandas as pd
from config.settings import Settings
from database.db_manager import DatabaseManager
from logs.logger import logger

class ReportGenerator:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.output_dir = Settings.REPORTS_DIR

    def generate_threat_report(self):
        query = """
            SELECT t.threat_type, t.severity, t.details, t.timestamp, u.username
            FROM threats t
            JOIN users u ON t.user_id = u.id
            ORDER BY t.timestamp DESC
        """
        records = self.db.execute_query(query)
        df = pd.DataFrame([dict(r) for r in records])
        
        if df.empty:
            df = pd.DataFrame(columns=["threat_type", "severity", "details", "timestamp", "username"])
            
        out_path = os.path.join(self.output_dir, 'threat_report.xlsx')
        try:
            df.to_excel(out_path, index=False)
            logger.info(f"Threat report successfully generated at {out_path}")
        except Exception as e:
            logger.error(f"Error generating threat report: {e}")
