# SAFIS — Secure Autonomous File Intelligence System

**"Autonomous Behavioral Intelligence and Threat Defense for Secure File Environments"**

SAFIS is an industry-level, local-first intelligent secure file ecosystem that authenticates users, applies dynamic role-based authorization, monitors behavioral activity continuously, and autonomously restricts dangerous actions using a local Machine Learning anomaly detection engine.

## Cover Overview

Traditional file management and authentication systems rely heavily on static Role-Based Access Control (RBAC). Once a user is authenticated and authorized, they often have carte blanche access to their permitted resources, making these systems highly vulnerable to compromised credentials, insider threats, and brute-force behavioral anomalies.

**SAFIS solves this by implementing Continuous Adaptive Trust.** 
The system does not just ask "Who are you?" but continuously monitors "How are you behaving?" By utilizing a local Scikit-Learn Isolation Forest model alongside a deterministic risk-scoring engine, SAFIS can detect when a legitimate user (or an attacker using stolen credentials) begins acting anomalously (e.g., spamming sensitive files out of hours). It autonomously revokes access and locks accounts *before* exfiltration occurs.

## Core Innovation

- **Behavioral Intelligence:** Tracks every action, frequency, and resource sensitivity to build a behavioral profile for every session.
- **Adaptive Security (Dynamic Risk Scoring):** Static roles are overridden by dynamic risk scores. High risk scores trigger autonomous account lockouts.
- **Local AI:** 100% local inference using `scikit-learn` Isolation Forest. No cloud dependencies, ensuring zero data leakage of sensitive telemetry.
- **Autonomous Threat Analysis:** Multithreaded background monitors and multiprocessing pipelines analyze data streams in real-time, escalating threats dynamically.

## Key Features

- **Dynamic Risk Scoring:** Algorithmic calculation of risk based on access velocity, time of day, failed attempts, and resource sensitivity.
- **Behavioral Anomaly Detection:** Local ML pipeline that identifies statistical outliers in access patterns.
- **Intelligent Access Restriction:** Autonomous "fail-closed" mechanism that locks accounts exceeding critical risk thresholds.
- **Secure File Intelligence:** Anti-path traversal, metadata inspection, and secure context-aware file read/write pipelines.
- **Structured Analytics:** High-performance multiprocessing pipeline (`pandas`, `numpy`) for log crunching.
- **Real-Time Monitoring:** Concurrent live thread monitoring for session hijacking (e.g., concurrent logins from different IPs).
- **Multi-Role Authorization:** Layered RBAC (Admin, Analyst, Auditor, Researcher, Viewer).
- **Production-Grade Logging:** Rotating, JSON-formatted structured logging for SIEM integration.

## System Architecture

SAFIS utilizes a layered, service-oriented architecture designed for scalability and separation of concerns.

```text
+-------------------------------------------------------------+
|                     Client / Trigger                        |
+-------------------------------------------------------------+
                              |
+-----------------------------v-------------------------------+
|                      Auth Engine                            |
|  (Authentication, JWT Sessions, Password Hashing, RBAC)     |
+-----------------------------+-------------------------------+
                              |
+-----------------------------v-------------------------------+
|                    Access Control                           |
|       (Contextual Authorization & Enforcement)              |
+-----------------------------+-------------------------------+
                              |
+-----------------------------v-------------------------------+
|                    Risk Engine                              |
| (Algorithmic Penalty Computation based on Telemetry)        |
+-----------------------------+-------------------------------+
                              |
+-----------------------------v-------------------------------+
|                  File Intelligence                          |
|    (Path Validation, Encrypted File Parsing, I/O)           |
+-----------------------------+-------------------------------+
                              |
+-----------------------------v-------------------------------+
|                   Threat Detector                           |
+-----------------------------+-------------------------------+
         |                                     |
+--------v---------+                  +--------v---------+
| Local ML Engine  |                  | Live Monitor     |
| (Isolation Forest|                  | (Multithreading) |
+--------+---------+                  +--------+---------+
         |                                     |
+--------v-------------------------------------v---------+
|                    Database (SQLite)                   |
|        (users, sessions, logs, threats, files)         |
+--------+-------------------------------------+---------+
         |                                     |
+--------v---------+                  +--------v---------+
| Analytics Engine |                  | Report Generator |
| (Multiprocessing)|                  | (Excel, Pandas)  |
+------------------+                  +------------------+
```

## Full Project Structure

```text
SAFIS/
│
├── analytics/           → Heavy data crunching & Visualizations
│   ├── data_pipeline.py → Multiprocessing Pandas logic
│   └── visualizer.py    → Matplotlib/Seaborn graph generation
│
├── auth/                → Identity & Access Management
│   ├── access_control.py→ Dynamic RBAC & Risk interception
│   └── auth_manager.py  → Secure login, session handling
│
├── config/              → Centralized configuration
│   └── settings.py      → Thresholds, ML configs, Paths
│
├── database/            → Persistence Layer
│   └── db_manager.py    → Thread-safe SQLite ORM and schemas
│
├── files/               → Secure Resource Handling
│   └── file_manager.py  → Path traversal prevention & safe I/O
│
├── logs/                → Audit & Telemetry
│   └── logger.py        → Rotating structured JSON logger
│
├── ml_engine/           → Local Artificial Intelligence
│   └── anomaly_detector.py → Isolation Forest training & inference
│
├── monitoring/          → Active Defense
│   ├── live_monitor.py  → Background multithreading anomaly scanner
│   └── threat_detector.py→ Real-time event analysis and escalation
│
├── reports/             → Compliance & Auditing
│   └── report_generator.py → Excel report generation
│
├── utils/               → Cross-cutting Concerns
│   └── security_utils.py→ SHA-256 Hashing, Path sanitization
│
├── main.py              → System orchestrator & Simulation execution
├── requirements.txt     → Dependencies
└── README.md            → Documentation
```

## Technology Stack

- **Python 3.10+**: Core programming language utilized for its robust data science and backend ecosystems.
- **NumPy & Pandas**: Essential for high-performance array manipulation and heavy log data aggregation within the analytics pipeline. 
- **Scikit-learn**: Used for the Isolation Forest algorithm. It provides efficient, robust local anomaly detection without cloud APIs.
- **Matplotlib & Seaborn**: Used for generating threat trend graphs and risk distribution heatmaps to provide SOC-like visibility.
- **Multithreading**: Implemented in the `LiveMonitor` to allow non-blocking, background scanning of database states (e.g., concurrent IPs) alongside the main application thread.
- **Multiprocessing**: Used in `DataPipeline` to chunk and aggregate large datasets across multiple CPU cores, bypassing the GIL for CPU-bound tasks.
- **SQLite3**: Lightweight, local-first database ensuring zero external setup. Designed with normalized tables and thread-safe connection handling.
- **Joblib**: Used for efficient ML model persistence (saving the Isolation Forest and Scaler objects).

## Python Concepts Demonstrated

- **Object-Oriented Programming (OOP)**: Strict use of classes, encapsulation, and composition (e.g., `FileManager` taking instances of `AccessControl` and `RiskEngine`).
- **Multithreading**: The `LiveMonitor` inherits from `threading.Thread` and uses `daemon=True` for background execution.
- **Multiprocessing**: `multiprocessing.Pool` and `numpy.array_split` are used to map-reduce log data chunks.
- **Exception Handling & Chaining**: Safe `try...except` blocks with precise error raising (e.g., `PermissionError`, `ValueError`) for fail-closed security.
- **Generators & Iterators**: Database row fetching utilizes optimal iteration patterns.
- **Class Methods & Singletons**: The Logger uses the `__new__` dunder method to enforce a Singleton pattern, ensuring thread-safe logging.

## Machine Learning Pipeline

1. **Preprocessing**: The system queries `access_history` and uses Pandas to clean timestamps and extract features (e.g., hour of the day).
2. **Feature Engineering**: Categorical variables (`action`, `status`) are encoded. Risk scores and temporal data are synthesized into a multidimensional feature vector.
3. **Normalization**: `StandardScaler` standardizes features by removing the mean and scaling to unit variance, critical for distance-based ML models.
4. **Isolation Forest**: Scikit-Learn's implementation is trained with a `contamination` factor of 0.05. It builds random decision trees; anomalies are isolated closer to the root of the tree due to their distinct characteristics.
5. **Persistence & Inference**: Model and scaler are saved via `joblib`. During runtime, single event vectors are reconstructed and passed to `model.predict()` in real-time.

## Security Engineering Concepts

- **Path Traversal Prevention**: `SecurityUtils.safe_path_join` verifies that resolving requested file paths does not escape the defined secure boundary (`os.path.abspath`).
- **Fail-Closed Design**: If an error occurs during risk computation or ML inference, the system defaults to highest risk or access denial.
- **Dynamic Authorization**: Static RBAC is intercepted by behavioral risk. Even Admins can be locked out if their risk score spikes.
- **Password Hashing**: Passwords are salted and hashed using SHA-256 (demonstrative of modern practices like Argon2/Bcrypt).

## Algorithms Section

### Adaptive Risk Scoring Algorithm

**Logic:**
Risk $R$ is a function of failed logins $L$, action frequency $F$, temporal anomaly $T$, and resource sensitivity $S$.

$$ R = \min(100, (\min(L \times 20, 60)) + Penalty(F) + T + S ) $$

- **$L$**: Number of failed logins in the past hour.
- **$Penalty(F)$**: +20 if actions > 10/min, +5 if > 5/min.
- **$T$**: +15 if outside business hours (08:00 - 18:00).
- **$S$**: +10 if resource contains keywords like "secret", "financial".

**Optimization Reasoning**: 
Instead of doing heavy complex aggregations per request, the risk engine queries indexed timestamps with bounded time windows (`timestamp > 1_hour_ago`), ensuring $O(1)$ to $O(\log n)$ lookup times, vital for latency-sensitive authorization checks.

## Database Design

**Normalized Schema**:
- `users`: Core identity (id, username, password_hash, role, is_locked).
- `sessions`: Session tracking (id, user_id, token, ip_address, device_info).
- `access_history`: Immutable audit log of all system interactions (id, user_id, action, resource, status, risk_score).
- `threats`: Escalated alerts generated by ML or rule-based logic (id, user_id, threat_type, severity).

**Query Example (Analytics)**:
```sql
SELECT user_id, COUNT(DISTINCT ip_address) as ip_count
FROM sessions WHERE is_active = 1
GROUP BY user_id HAVING ip_count > 1;
```

## Data Processing & Analytics

The `DataPipeline` reads thousands of audit rows. Since this is CPU-bound and Pandas is restricted by the GIL, we utilize `multiprocessing.Pool` to chunk the DataFrame using `numpy.array_split`. Each CPU core computes aggregations (`total_actions`, `high_risk_actions`) in parallel, and the main process reduces these into a final statistical dictionary, achieving near-linear speedup on multicore systems.

## Installation Guide

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/SAFIS.git
cd SAFIS

# 2. Create and activate a Virtual Environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Mac/Linux:
source venv/bin/activate

# 3. Install Requirements
pip install -r requirements.txt

# 4. Execute the Simulation Flow
python main.py
```

## Configuration Guide

Modify `config/settings.py` to tune the system:
- `MAX_LOGIN_ATTEMPTS`: Lockout threshold.
- `RISK_THRESHOLD_CRITICAL`: Score required for autonomous restriction (Default: 90.0).
- `ISOLATION_FOREST_CONTAMINATION`: Expected percentage of anomalous traffic in baseline (Default: 0.05).

## Execution Flow

1. **Initialization**: DB schema is built; folders are created.
2. **Baseline Generation**: Dummy users perform standard read operations, building an expected baseline.
3. **ML Training**: The Isolation Forest model trains on the baseline data to understand "normal".
4. **Active Defense**: The `LiveMonitor` background thread begins.
5. **Attack Simulation**: An attacker attempts brute-forcing, logs in, and spams restricted file access.
6. **Autonomous Response**: Risk scores spike. The Access Control engine detects critical risk and autonomously locks the attacker's account. The ML engine simultaneously flags the outlier behavior.
7. **Reporting**: Analytics compile the chaos into Matplotlib charts and an Excel threat report.

## Sample Outputs

**Analytics Example:**
```json
{
  "total_actions": 145,
  "high_risk_actions": 6,
  "failed_actions": 4
}
```

**Log Snippet:**
```json
{"timestamp": "2023-10-25T14:32:00", "level": "CRITICAL", "module": "access_control", "message": "Autonomous restriction! Risk score 95.0 exceeds critical threshold.", "user_id": 4}
```

## Scalability Discussion

- **Microservices Transition**: The modular design allows `auth_manager`, `risk_scorer`, and `anomaly_detector` to be split into separate microservices communicating via gRPC or Kafka.
- **Database Scalability**: SQLite is used for local zero-dependency testing. By changing the connection factory in `db_manager.py`, this seamlessly scales to PostgreSQL using SQLAlchemy or asyncpg.
- **ML Scalability**: The local Scikit-Learn model is fast but single-node. For massive scale, this can be transitioned to an Apache Spark MLlib pipeline.

## Future Improvements

- **Federated Learning**: Aggregate anomaly detection models across multiple branch locations without sharing raw access logs.
- **Graph-Based Threat Analysis**: Use NetworkX to map lateral movement between files and users.
- **SIEM Integration**: Forward JSON logs to Splunk or ELK stack using a dedicated logging handler.

## Research & Engineering Perspective

SAFIS is built beyond the scope of a standard tutorial CRUD app. It bridges the gap between Backend Engineering, Security Architecture, and Applied AI. 
It demonstrates systems thinking: recognizing that authentication is not a one-time gate, but a continuous verification process. It solves the real-world problem of compromised credentials by analyzing the *context* and *velocity* of API/file calls using O(1) mathematical penalties and unsupervised machine learning.

## Interview Discussion Guide

**Q: Why use Multiprocessing over Multithreading for analytics?**
**A**: Python's Global Interpreter Lock (GIL) prevents multiple threads from executing Python bytecodes simultaneously. Since Pandas analytics is heavily CPU-bound, multithreading would provide no speedup. `multiprocessing` spawns separate OS processes with their own memory space and GIL, allowing true parallel CPU utilization.

**Q: How does the system handle concurrent database writes safely?**
**A**: `DatabaseManager` utilizes `threading.local()` to provide thread-specific database connections, preventing thread-interleaving crashes in SQLite while allowing the LiveMonitor and Main thread to operate concurrently.

**Q: Why Isolation Forest instead of a Neural Network?**
**A**: Isolation Forest is an unsupervised algorithm highly optimized for anomaly detection on tabular/structured data. It requires significantly less training data and compute power than deep learning autoencoders, making it perfect for rapid local inference without GPUs.

**Q: Explain how Path Traversal is prevented.**
**A**: We use `os.path.abspath` to resolve the absolute path of the requested file. We then strictly verify that this resolved path `.startswith()` the predefined secure base directory. If an attacker passes `../../etc/passwd`, the absolute path will escape the base directory, causing the validation to fail immediately.

## Performance Considerations
- **Memory Efficiency**: The ML pipeline is trained strictly on metadata (integer IDs, numeric scores, enums), never pulling full raw file contents into memory.
- **Analytics Optimization**: Utilizing `np.array_split` to divide Pandas DataFrames avoids deep copying logic and drastically speeds up parallel dispatch overhead.

## License

MIT License

## Contributors

Developed by the SAFIS Engineering Team.

## Final Engineering Summary

SAFIS represents a modern, zero-trust engineering paradigm. By tightly coupling robust Object-Oriented backend design with unsupervised Machine Learning, the system does not passively wait for security rules to be triggered. It proactively identifies deviations in human/bot behavior and executes deterministic kill-chains (account lockouts), reflecting the highest standards of production-grade security engineering.
