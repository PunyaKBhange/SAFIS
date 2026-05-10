"""
Live Monitor Thread.
Periodically scans for anomalous state like concurrent logins across different IPs.
"""
import threading
import time
from database.db_manager import DatabaseManager
from logs.logger import logger

class LiveMonitor(threading.Thread):
    def __init__(self, db_manager: DatabaseManager, interval: int = 10):
        super().__init__(daemon=True)
        self.db = db_manager
        self.interval = interval
        self.running = True

    def run(self):
        logger.info("Live Monitoring Thread Started.")
        while self.running:
            try:
                self._check_concurrent_logins()
                time.sleep(self.interval)
            except Exception as e:
                logger.error(f"Error in LiveMonitor: {e}")

    def _check_concurrent_logins(self):
        """Find users with multiple active sessions from different IPs."""
        query = """
            SELECT user_id, COUNT(DISTINCT ip_address) as ip_count
            FROM sessions
            WHERE is_active = 1
            GROUP BY user_id
            HAVING ip_count > 1
        """
        results = self.db.execute_query(query)
        for row in results:
            user_id = row['user_id']
            logger.warning(f"Concurrent login anomaly detected for user_id: {user_id}")
            self.db.execute_query(
                "INSERT INTO threats (user_id, threat_type, severity, details) VALUES (?, ?, ?, ?)",
                (user_id, "CONCURRENT_LOGINS", "MEDIUM", "Multiple active IPs detected.")
            )

    def stop(self):
        self.running = False
        logger.info("Live Monitoring Thread Stopped.")
