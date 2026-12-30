# CyberShield AI

An AI-powered threat detection and response system developed
to explore the application of machine learning in cybersecurity.

## Overview

CyberShield combines machine learning, anomaly detection,
rule-based security analysis and threat intelligence into
a unified security dashboard.

## Key Features

- Phishing URL detection
- Hybrid network intrusion detection
- Brute-force attack detection
- Port scan detection
- Traffic flood detection
- CSV-based security log analysis
- File risk analysis
- VirusTotal threat intelligence integration
- Simulated IP blocking and automatic response
- Security analytics and activity monitoring
- JWT authentication and API rate limiting

## Technology Stack

- Language: Python
- Backend: FastAPI
- Frontend: HTML, CSS, JavaScript
- Database: SQLite
- Machine Learning: Scikit-learn
- Data Processing: Pandas, NumPy
- Authentication: JWT and Argon2
- Visualization: Chart.js

## Machine Learning Performance

| Model | Accuracy |
|---|---:|
| Random Forest | 83.34% |
| Isolation Forest | 80.15% |
| Hybrid Intrusion Detection | 86.42% |
| Phishing Detection V2 | 99.48% |

Network models were evaluated using the NSL-KDD dataset.
The phishing model was evaluated using a domain-grouped
split of the PhiUSIIL dataset.

## API Performance

| Endpoint | Average Response Time |
|---|---:|
| Health | 1.51 ms |
| Statistics | 8.25 ms |
| Phishing Detection | 79.83 ms |
| Network Detection | 59.38 ms |
| Alerts | 11.85 ms |

Local benchmark: 25 out of 25 successful requests.

## Security Features

- Password hashing using Argon2
- JWT-based authentication
- HTTP-only session cookies
- Input validation
- Parameterized SQL queries
- API rate limiting
- File upload restrictions
- Security response headers

## Local Setup

Install dependencies:

    python -m pip install -r requirements.txt

Configure the session secret:

    export CYBERSHIELD_SECRET=$(python -c 'import secrets; print(secrets.token_hex(32))')

Create a local administrator:

    python create_admin.py

Start the application:

    python -m uvicorn app:app --host 127.0.0.1 --port 8000

Dashboard: http://127.0.0.1:8000/dashboard

API documentation: http://127.0.0.1:8000/docs

The VirusTotal integration requires a separately configured
VT_API_KEY environment variable.

## Limitations

CyberShield is an educational cybersecurity prototype.
Its evaluation metrics are based on historical datasets
and local benchmarks, not live production traffic.

IP blocking and automated responses are simulated.
File risk analysis is heuristic and is not an antivirus engine.
The system does not guarantee detection of every threat.

## Development Status

Core implementation and local testing completed.
Cloud deployment and deployment security review in progress.

## Developer

Aryan Singh

B.Tech - Information Technology

Galgotias College of Engineering and Technology

Copyright (c) 2026 Aryan Singh.
Third-party components remain subject to their respective licenses.
