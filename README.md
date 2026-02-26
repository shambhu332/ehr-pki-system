# Advanced PKI-Based EHR System

ST6051CEM Practical Cryptography — Softwarica College / Coventry University

## Description
A production-grade PKI-based Electronic Health Records system implementing:
- RSA-2048 key pairs and X.509 v3 certificates
- RSA-PSS document signing with SHA-256
- AES-256-CFB private key encryption with PBKDF2
- Certificate revocation and audit logging
- 5-role web portal: CA Officer, Doctor, Nurse, Admin, Patient

## How to Run

### Backend
cd backend
pip install -r requirements.txt
python app.py

### Frontend
cd frontend
python -m http.server 8080

Open browser at http://localhost:8080

## Tech Stack
- Python 3.12
- Flask 3.0
- cryptography 42.0
- HTML5 / CSS3 / Vanilla JavaScript