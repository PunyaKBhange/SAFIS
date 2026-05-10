"""
Database configuration and ORM logic using sqlite3.
Handles normalized table creation and complex queries.
"""
import sqlite3
import os
import threading
from typing import List, Dict, Any
from config.settings import Settings
from logs.logger import logger

class DatabaseManager:
    """Manages SQLite connections and executes queries in a thread-safe manner."""
    
    def __init__(self):
        self.db_path = Settings.DB_PATH
        self.local = threading.local()
        self._initialize_tables()

    def get_connection(self):
        """Thread-local connection for concurrent execution."""
        if not hasattr(self.local, "connection"):
            self.local.connection = sqlite3.connect(self.db_path, check_same_thread=False)
            self.local.connection.row_factory = sqlite3.Row
        return self.local.connection

    def _initialize_tables(self):
        """Creates the normalized database schema."""
        schema = '''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            is_locked BOOLEAN DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            session_token TEXT UNIQUE NOT NULL,
            ip_address TEXT,
            device_info TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            is_active BOOLEAN DEFAULT 1,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS access_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            resource TEXT,
            status TEXT NOT NULL,
            risk_score REAL DEFAULT 0.0,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            threat_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            details TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        '''
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.executescript(schema)
            conn.commit()
            logger.info("Database schema initialized successfully.")
        except sqlite3.Error as e:
            logger.error(f"Database initialization failed: {e}")
            raise

    def execute_query(self, query: str, params: tuple = ()) -> Any:
        """Executes a parameterized query safely."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute(query, params)
            if query.strip().upper().startswith("SELECT"):
                return cursor.fetchall()
            conn.commit()
            return cursor.lastrowid
        except sqlite3.Error as e:
            logger.error(f"Query execution failed: {e}", extra={"query": query})
            raise
