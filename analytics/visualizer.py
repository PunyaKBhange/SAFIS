"""
Visualization engine using matplotlib and seaborn.
Generates threat trend graphs, risk heatmaps, and behavior analytics.
"""
import os
import matplotlib.pyplot as plt
import seaborn as sns
from config.settings import Settings
from analytics.data_pipeline import DataPipeline
from database.db_manager import DatabaseManager

class Visualizer:
    def __init__(self, db_manager: DatabaseManager):
        self.pipeline = DataPipeline(db_manager)
        self.output_dir = Settings.VISUALIZATIONS_DIR

    def generate_risk_distribution(self):
        df = self.pipeline.extract_access_data()
        if df.empty:
            return
            
        plt.figure(figsize=(10, 6))
        sns.histplot(df['risk_score'], bins=20, kde=True, color='red')
        plt.title('Distribution of Access Risk Scores')
        plt.xlabel('Risk Score')
        plt.ylabel('Frequency')
        
        out_path = os.path.join(self.output_dir, 'risk_distribution.png')
        plt.savefig(out_path)
        plt.close()

    def generate_action_status_chart(self):
        df = self.pipeline.extract_access_data()
        if df.empty:
            return
            
        plt.figure(figsize=(8, 5))
        sns.countplot(data=df, x='action', hue='status')
        plt.title('Action Status Counts')
        plt.xticks(rotation=45)
        plt.tight_layout()
        
        out_path = os.path.join(self.output_dir, 'action_status.png')
        plt.savefig(out_path)
        plt.close()
