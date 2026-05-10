"""
Main Entry Point for SAFIS.
Demonstrates the full end-to-end execution flow including:
- Architecture Initialization
- User Authentication
- ML Model Training (Isolation Forest)
- Real-time Threat Monitoring (Multithreading)
- Risk-based Autonomous Restriction
- Heavy Analytics Processing (Multiprocessing)
- Visualization & Reporting
"""
import time
import random
import os
from config.settings import Settings
from database.db_manager import DatabaseManager
from logs.logger import logger
from auth.auth_manager import AuthManager
from auth.access_control import AccessControl
from risk_engine.risk_scorer import RiskEngine
from files.file_manager import FileManager
from ml_engine.anomaly_detector import AnomalyDetector
from monitoring.threat_detector import ThreatDetector
from monitoring.live_monitor import LiveMonitor
from analytics.data_pipeline import DataPipeline
from analytics.visualizer import Visualizer
from reports.report_generator import ReportGenerator

def simulate_normal_traffic(auth, access_ctrl, file_mgr, num_events=30):
    logger.info("--- SIMULATING NORMAL TRAFFIC (BASELINE) ---")
    users = ["admin_user", "analyst_user", "viewer_user"]
    for _ in range(num_events):
        user = random.choice(users)
        try:
            token = auth.login(user, "password123", "192.168.1.10", "MacBook")
            try:
                if user == "admin_user" or user == "analyst_user":
                    file_mgr.read_file(token, "public_data.txt")
            except Exception:
                pass
        except Exception:
            pass

def main():
    logger.info("Initializing SAFIS - Secure Autonomous File Intelligence System...")
    
    # 1. Initialize Components
    db = DatabaseManager()
    auth = AuthManager(db)
    access_ctrl = AccessControl(db)
    risk_engine = RiskEngine(db)
    file_mgr = FileManager(access_ctrl, risk_engine)
    anomaly_detector = AnomalyDetector(db)
    threat_detector = ThreatDetector(db, anomaly_detector)
    
    # Setup some dummy secure files
    with open(os.path.join(Settings.SECURE_FILES_DIR, "public_data.txt"), "w") as f:
        f.write("Some public data.")
    with open(os.path.join(Settings.SECURE_FILES_DIR, "secret_financials.csv"), "w") as f:
        f.write("id,amount\n1,1000\n2,5000")

    # 2. Register Users
    logger.info("Registering users...")
    try:
        auth.register_user("admin_user", "password123", "Admin")
        auth.register_user("analyst_user", "password123", "Analyst")
        auth.register_user("viewer_user", "password123", "Viewer")
        attacker_id = auth.register_user("attacker_user", "password123", "Viewer")
    except ValueError:
        attacker_id = db.execute_query("SELECT id FROM users WHERE username='attacker_user'")[0]['id']

    # 3. Baseline Data Generation
    simulate_normal_traffic(auth, access_ctrl, file_mgr, 50)
    
    # 4. Train ML Model
    logger.info("--- TRIGGERING LOCAL ML TRAINING PIPELINE ---")
    anomaly_detector.train_model()

    # 5. Start Live Monitoring Thread
    monitor = LiveMonitor(db, interval=2)
    monitor.start()

    # 6. Simulate Attacker Traffic
    logger.info("--- SIMULATING ATTACKER BEHAVIOR ---")
    
    # Attacker fails login multiple times (triggers risk score increase)
    for _ in range(4):
        try:
            auth.login("attacker_user", "wrong_password", "10.0.0.99", "Kali_Linux")
        except Exception:
            pass

    # Attacker eventually logs in
    try:
        token = auth.login("attacker_user", "password123", "10.0.0.99", "Kali_Linux")
        
        # Concurrent login anomaly (triggers monitor)
        auth.login("attacker_user", "password123", "10.0.0.100", "Kali_Linux")

        # Attacker tries to read sensitive file out of role, spamming it (triggers risk threshold)
        for _ in range(6):
            try:
                # Pass risk into threat detector
                risk = risk_engine.calculate_risk(attacker_id, "READ", "secret_financials.csv")
                threat_detector.analyze_event(attacker_id, "READ", "secret_financials.csv", "DENIED", risk)
                file_mgr.read_file(token, "secret_financials.csv")
            except Exception as e:
                logger.warning(f"Autonomous defense triggered: {e}")
            time.sleep(0.1)

    except Exception as e:
        logger.error(f"Attacker login failed/account locked: {e}")

    # Allow monitor to catch concurrent login
    time.sleep(3)
    monitor.stop()

    # 7. Analytics and Reports
    logger.info("--- GENERATING ANALYTICS AND REPORTS ---")
    pipeline = DataPipeline(db)
    stats = pipeline.run_heavy_analytics()
    logger.info(f"Aggregated Stats from Multiprocessing Pipeline: {stats}")
    
    visualizer = Visualizer(db)
    visualizer.generate_risk_distribution()
    visualizer.generate_action_status_chart()
    
    report_gen = ReportGenerator(db)
    report_gen.generate_threat_report()
    
    logger.info("SAFIS Execution Completed Successfully. Check logs, visualisations, and reports folders.")

if __name__ == "__main__":
    main()
