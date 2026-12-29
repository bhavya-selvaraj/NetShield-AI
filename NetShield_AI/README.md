# ABCD - Network Intrusion Detection & Predictive Monitoring Platform

### AI-Powered Cybersecurity SOC Platform with Role-Based Access Control (RBAC) & Protocol Telemetry

A fullstack Cybersecurity Security Operations Center (SOC) platform matching your exact dashboard screenshot, branded as **ABCD**.

---

## 1. Key Highlights of ABCD

- **Custom Branding**: Fully rebranded to **ABCD** with purple shield identity, matching the exact dark-mode design layout.
- **Visual Accuracy**:
  - Top 5 Metric Cards with Sparklines: Total Alerts (`2,458`), Critical Alerts (`156`), Blocked Attacks (`1,324`), Traffic Analyzed (`2.45 TB`), Active Connections (`8,547`).
  - **Traffic Overview Line Graph** (May 15 - May 21 with Normal, Suspicious, and Malicious lines).
  - **Top Attack Types Donut Graph** with centered total `2,458` (DDoS Attack 32.4%, Port Scan 23.8%, SQL Injection 18.1%, XSS Attack 12.7%, Brute Force 7.8%, Others 5.2%).
  - **Recent Alerts Table** with matching attacks, IP addresses, severity pills, and action badges (Blocked, Flagged, Logged).
  - **System Status Bars**: CPU 58%, Memory 74%, Disk 42%, Network 68%.
  - Status Indicator: 🟢 *All systems operational* | *Version 2.1.0*.
- **Database Flexibility**: Natively supports both **PostgreSQL** (`abcd_db`) and **SQLite** (`abcd.db`).
- **Complete Module 1 (User Management)**:
  - Salted PBKDF2 password hashing & RFC 7519 JWT session authentication.
  - Role-Based Access Control (**Administrator**, **Team Lead / Supervisor**, **Security Analyst**).
  - Team creation and member assignments.
  - Multi-field searchable immutable audit logging.
- **Complete Module 2 (Mentor Tasks 1 & 2)**:
  - Protocol analysis: TCP vs UDP, HTTP, HTTPS, DNS, ICMP, ARP, UNKNOWN.
  - Traffic analytics: Top active source & destination IPs (Top Talkers), traffic direction (Incoming/Outgoing/Internal), and multi-criteria filters (IP, protocol, port).
  - Pre-loaded benchmark datasets: **CICIDS2017** and **UNSW-NB15**.

---

## 2. How to Run ABCD

### Option 1: Double-Click Launcher (Windows)
Double-click `start_abcd.bat` in the project root folder.

### Option 2: Terminal / PowerShell
```powershell
cd "c:\Users\BHAVYA SELVARAJ\Downloads\user mgt"
python run_server.py
```

### Accessing the Dashboard
- **Web SOC Dashboard**: [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- **Interactive API Swagger**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

---

## 3. Demo Credentials

| Role | Username / Email | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **👑 Administrator** | `admin` / `admin@soc.local` | `Admin@123` | Full control: user management, roles, teams, audit logs, SOC monitoring. |
| **⭐ Team Lead** | `lead_sarah` / `sarah.lead@soc.local` | `Lead@123` | Supervisor: team oversight, assigned analyst management, incident review. |
| **🛡️ Security Analyst** | `analyst_john` / `john.analyst@soc.local` | `Analyst@123` | Operational: packet inspection, alerts review, protocol analysis, dataset loader. |


## Anomaly Detection Module

The Anomaly Detection page is available from the left navigation after signing in.

Features:
- **Network behavior analysis:** analyzes stored packet/flow telemetry, including packet size, ports, protocol, direction and source-IP activity.
- **Suspicious activity detection:** flags configured sensitive destination ports, unusually active source IPs, unusually large flows and records already labeled Suspicious or Malicious.
- **Pattern recognition:** groups findings by the reason detected.
- **Anomaly classification:** combines Isolation Forest outlier detection with transparent behavior rules and displays Normal, Suspicious and Malicious counts.

API: `GET /api/anomaly/analysis?limit=1000` (JWT authentication required).

The model requires at least 10 records to run Isolation Forest; with fewer records, behavioral rules are used. This module analyzes records already stored in the application (including imported sample datasets). It does not perform live packet capture, and its findings should be validated by a security analyst before taking action.


## Intrusion Prediction Module

A dedicated **Intrusion Prediction** page is available in the left navigation.

Features:
- **Threat prediction:** derives a current threat level from observed network indicators.
- **Attack probability analysis:** displays a 0–100 heuristic attack-risk index. This is a prioritization score, not a calibrated statistical probability.
- **Risk scoring:** scores records using existing labels, commonly targeted/admin ports, unusually active source IPs, large flows and unknown protocols.
- **Intrusion forecasting:** compares suspicious/malicious event counts in the recent and older halves of the selected telemetry window and extrapolates a simple trend.

API: `GET /api/prediction/forecast?limit=2000` (JWT authentication required).

**Important limitation:** this module analyzes stored telemetry, not live packet streams. Its forecast is a lightweight trend estimate, not a guarantee that an attack will occur. Results should be validated by a security analyst and must not trigger automatic blocking by themselves.
