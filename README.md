# CyberIDS — AI-Powered Intrusion Detection & Prevention System

Graduation project demo. This is a **preview/testing build** — core trained
detection models are excluded (see `models/README.md`).

## Overview
- AI-powered network Intrusion Detection & Prevention System (IDPS)
- Combines Isolation Forest + XGBoost for anomaly/threat detection
- Web dashboard (Flask) for monitoring, threats, SOC workflow, and reports

## Modules
- `network_analyzer` — network traffic monitoring
- `payload_analyzer` — payload/content inspection
- `link_analyzer` — malicious link/URL detection
- `file_analyzer` — file-based threat scanning
- `soc_manager` — SOC incident handling

## Tech Stack
- Backend: Python (Flask)
- Database: MySQL (production) / SQLite (this demo)
- ML: scikit-learn, XGBoost
- Frontend: HTML, CSS, JS (Chart.js)

## Setup
```
pip install -r requirements.txt
cp .env.example .env   # fill in your own SECRET_KEY, DB credentials
python init_db.py
python app.py
```

## Demo Credentials
```
username: admin
password: demo12345
```
⚠️ Change immediately in any non-local deployment.

## Note
Trained model files and the full production detection pipeline are not
included in this public repository. This build is intended for UI/workflow
review and testing only.

## License
TBD
