"""
Data Pipeline.
Uses Pandas and multiprocessing to crunch heavy log and access statistics.
"""
import pandas as pd
import numpy as np
import multiprocessing as mp
from database.db_manager import DatabaseManager
from logs.logger import logger

def process_data_chunk(chunk) -> dict:
    """Process a chunk of data for parallel processing."""
    # Failsafe: If the data lost its DataFrame wrapper during multiprocessing serialization
    if not isinstance(chunk, pd.DataFrame):
        chunk = pd.DataFrame(chunk, columns=['user_id', 'action', 'status', 'risk_score', 'timestamp'])
        
    stats = {
        'total_actions': len(chunk),
        'high_risk_actions': len(chunk[chunk['risk_score'].astype(float) > 75.0]),
        'failed_actions': len(chunk[chunk['status'] == 'FAILED'])
    }
    return stats

class DataPipeline:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def extract_access_data(self) -> pd.DataFrame:
        query = "SELECT user_id, action, status, risk_score, timestamp FROM access_history"
        records = self.db.execute_query(query)
        df = pd.DataFrame([dict(r) for r in records])
        if not df.empty:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
        return df

    def run_heavy_analytics(self) -> dict:
        """Uses multiprocessing to chunk and analyze data."""
        df = self.extract_access_data()
        if df.empty:
            return {}

        # Safely split dataframe into chunks using native Pandas slicing 
        # to guarantee the chunks remain DataFrames and don't convert to NumPy arrays.
        num_cores = min(mp.cpu_count(), 4)
        if len(df) < num_cores:
            chunks = [df]
        else:
            chunk_size = max(1, len(df) // num_cores)
            chunks = [df.iloc[i:i + chunk_size] for i in range(0, len(df), chunk_size)]

        logger.info(f"Running multiprocessing analytics with {num_cores} cores.")
        
        with mp.Pool(num_cores) as pool:
            results = pool.map(process_data_chunk, chunks)
            
        # Aggregate results
        aggregated = {
            'total_actions': sum(r['total_actions'] for r in results),
            'high_risk_actions': sum(r['high_risk_actions'] for r in results),
            'failed_actions': sum(r['failed_actions'] for r in results),
        }
        logger.info(f"Analytics aggregation complete: {aggregated}")
        return aggregated
