# 🏥 Advanced PKI-Based EHR System

## 🔍 Overview

This system demonstrates a complete **Public Key Infrastructure (PKI)** implementation for an Electronic Health Records environment. It allows a Certificate Authority to issue X.509 v3 certificates to clinical staff, who can then digitally sign medical documents using RSA-PSS. Patients can independently verify the authenticity and integrity of their records without needing any login credentials.

The system supports **five distinct roles** with dedicated web portals, all communicating with a Flask REST API that handles all cryptographic operations server-side.

---

## ✨ Features

| Feature | Description |
|---|---|
| **X.509 v3 Certificates** | CA Officer issues PKI certificates to clinical staff |
| **RSA-PSS Signing** | Doctors and nurses sign documents with SHA-256 |
| **AES-256-CFB Encryption** | Private keys encrypted at rest with PBKDF2 key derivation |
| **5-Step Verification** | Certificate parsing → Revocation check → Trust chain → Validity period → Signature |
| **Certificate Revocation** | Admin can blacklist compromised certificates instantly |
| **Tamper Detection** | Any modification to a signed document is detected cryptographically |
| **Audit Logging** | All PKI events logged with ISO timestamps |
| **No Patient Login** | Public verification — patients need no account |
| **Docker Ready** | Full containerised deployment with docker compose |

---

## 🏗 System Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    FRONTEND (Port 8080)                 │
│                                                         │
│  index.html  ca.html  doctor.html  nurse.html           │
│  admin.html  patient.html  styles.css  utils.js         │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTP REST API (fetch)
                       ▼
┌─────────────────────────────────────────────────────────┐
│                   BACKEND (Port 5000)                   │
│                                                         │
│  app.py — Flask REST API (8 endpoints)                  │
│  pki_core.py — Cryptographic Engine                     │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                   CA STORAGE (/ca)                      │
│                                                         │
│  ca.crt              — Root CA certificate (PEM)        │
│  ca.key              — Root CA private key              │
│  revoked_serials.txt — Revocation blacklist             │
│  audit_log.json      — Full PKI event log               │
└─────────────────────────────────────────────────────────┘
```

---

## 🛠 Tech Stack

| Layer | Technology | Version |
|---|---|---|
| Backend API | Flask | 3.0.0 |
| CORS | Flask-CORS | 4.0.0 |
| Cryptography | cryptography (PyCA) | 42.0.0 |
| Key Algorithm | RSA-2048 | — |
| Signing Scheme | RSA-PSS with SHA-256 | — |
| Key Encryption | AES-256-CFB + PBKDF2-HMAC-SHA256 | — |
| Certificates | X.509 v3 | — |
| KDF Iterations | PBKDF2 480,000 rounds | — |
| Frontend | HTML5 / CSS3 / Vanilla JS | — |
| Web Server | Python HTTP Server / Nginx | — |
| Container | Docker + Docker Compose | — |
| Language | Python | 3.12 |

---

## 📁 Project Structure

```
ehr_system/
├── docker-compose.yml          # Orchestrates both containers
├── .dockerignore               # Excludes venv and CA keys from Docker
├── .gitignore                  # Excludes CA keys and venv from Git
├── README.md                   # This file
│
├── backend/
│   ├── Dockerfile              # Python 3.12-slim container
│   ├── app.py                  # Flask REST API — 8 endpoints
│   ├── pki_core.py             # Cryptographic engine (RSA, AES, X.509)
│   └── requirements.txt        # flask, flask-cors, cryptography
│
├── frontend/
│   ├── Dockerfile              # Nginx:alpine container
│   ├── index.html              # Home — 5 portal cards
│   ├── ca.html                 # CA Officer — issue certificates
│   ├── doctor.html             # Doctor — sign medical records
│   ├── nurse.html              # Nurse — sign nursing records
│   ├── admin.html              # Admin — revoke certs, audit log
│   ├── patient.html            # Patient — verify documents
│   ├── styles.css              # Shared styles with role-based colours
│   └── utils.js                # Shared JS: apiPost, apiGet, showResult
│
└── ca/                         # Auto-generated on first run
    ├── ca.crt                  # Root CA certificate (safe to share)
    ├── ca.key                  # Root CA private key (NEVER share)
    ├── revoked_serials.txt     # Revocation blacklist
    └── audit_log.json          # PKI event audit trail
```

---

## 🚀 Getting Started

### Prerequisites

| Tool | Minimum Version | Check Command |
|---|---|---|
| Python | 3.10+ | `python --version` |
| pip | 23+ | `pip --version` |
| Docker Desktop | 4.0+ | `docker --version` |
| Git | 2.30+ | `git --version` |

---

### Run Locally

**1. Clone the repository**

```bash
git clone https://github.com/yourusername/ehr-pki-system.git
cd ehr-pki-system
```

**2. Create and activate a virtual environment**

```bash
# Create
python -m venv venv

# Activate on Linux / Mac
source venv/bin/activate

# Activate on Windows
venv\Scripts\activate
```

**3. Install backend dependencies**

```bash
cd backend
pip install -r requirements.txt
```

**4. Start the backend**

```bash
python app.py
```

You should see:
```
Root CA initialised successfully
Running on http://0.0.0.0:5000
```

**5. Start the frontend (open a second terminal)**

```bash
cd frontend
python -m http.server 8080
```

**6. Open in browser**

```
http://localhost:8080
```

---

### Run with Docker

> **Requires Docker Desktop** to be installed and running.

**1. Clone the repository**

```bash
git clone https://github.com/yourusername/ehr-pki-system.git
cd ehr-pki-system
```

**2. Build and start both containers**

```bash
docker compose up --build
```

**3. Open in browser**

```
Frontend: http://localhost:8080
Backend:  http://localhost:5000/health
```

**4. Stop the containers**

```bash
docker compose down
```

**Run in background (optional)**

```bash
docker compose up --build -d
```

**Useful Docker commands**

```bash
docker ps                        # List running containers
docker compose logs backend      # View backend logs
docker compose logs frontend     # View frontend logs
docker compose restart           # Restart both containers
docker compose down -v           # Stop and delete all CA data
```

---

## 📡 API Endpoints

Base URL: `http://localhost:5000`

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Backend status check |
| `GET` | `/ca/cert` | Return Root CA certificate PEM |
| `GET` | `/revoked` | List all revoked serial numbers |
| `GET` | `/audit/log` | Return full PKI audit log |
| `POST` | `/register` | Issue X.509 v3 certificate to clinician |
| `POST` | `/sign` | Sign document with RSA-PSS |
| `POST` | `/verify` | Verify signed document (5-step pipeline) |
| `POST` | `/revoke` | Revoke certificate by serial number |

### Example: Issue a Certificate

```bash
curl -X POST http://localhost:5000/register \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Dr. Sarah Chen",
    "email": "s.chen@hospital.nhs.uk",
    "role": "Doctor",
    "passphrase": "SecurePass123"
  }'
```

### Example: Verify a Document

```bash
curl -X POST http://localhost:5000/verify \
  -H "Content-Type: application/json" \
  -d '{
    "document": "PRESCRIPTION\nDate: 20/01/2026\n...",
    "signature": "3f8a2b1c...",
    "certificate": "-----BEGIN CERTIFICATE-----\n..."
  }'
```

---

## 🖥 Portals

| Portal | File | Role | Accent Colour |
|---|---|---|---|
| CA Officer | `ca.html` | Issue X.509 certificates | Purple |
| Doctor | `doctor.html` | Sign prescriptions and diagnoses | Blue |
| Nurse | `nurse.html` | Sign vitals and care notes | Green |
| Admin | `admin.html` | Revoke certificates, view audit log | Red |
| Patient | `patient.html` | Verify document authenticity | Amber |

---

## 🔐 Cryptographic Design

### Certificate Issuance Flow

```
CA Officer fills form
       │
       ▼
RSA-2048 key pair generated
       │
       ├──► Public key → X.509 v3 certificate (signed by Root CA)
       │
       └──► Private key → AES-256-CFB encrypted using PBKDF2
                           (salt + iv + ciphertext stored as JSON)
```

### Document Signing Flow

```
Clinician pastes certificate + encrypted key + passphrase
       │
       ▼
PBKDF2-HMAC-SHA256 derives decryption key (480,000 iterations)
       │
       ▼
AES-256-CFB decrypts private key
       │
       ▼
RSA-PSS signs document with SHA-256 + MAX_LENGTH salt
       │
       ▼
Hex signature returned → bundled with document + certificate
```

### 5-Step Verification Pipeline

```
Step 1 — Parse certificate PEM and extract subject fields
Step 2 — Check serial number against revocation blacklist
Step 3 — Verify certificate was signed by Root CA (trust chain)
Step 4 — Check certificate validity period (not expired)
Step 5 — Verify RSA-PSS signature against document content
```

### Audit Log Event Types

| Event | Trigger |
|---|---|
| `CA_INITIALIZED` | Root CA created on system startup |
| `CERT_ISSUED` | Certificate issued to a clinician |
| `DOC_SIGNED` | Document signed by a clinician |
| `VERIFY_SUCCESS` | All 5 verification steps passed |
| `VERIFY_TAMPERED` | Signature mismatch — document was modified |
| `VERIFY_REVOKED` | Certificate serial is on the blacklist |
| `VERIFY_EXPIRED` | Certificate validity period has passed |
| `VERIFY_UNTRUSTED` | Certificate not issued by the Root CA |
| `CERT_REVOKED` | Certificate revoked by the admin |

---

## 🔒 Security Features

- **Private keys never leave the client browser in plaintext** — always encrypted with AES-256-CFB before transmission
- **PBKDF2 with 480,000 iterations** — resistant to brute-force attacks on passphrases
- **RSA-PSS with MAX_LENGTH salt** — stronger than PKCS#1 v1.5, prevents signature forgery
- **X.509 v3 extensions** — BasicConstraints, KeyUsage, SubjectAltName all enforced
- **Trust chain verification** — self-signed certificates are always rejected
- **Revocation blacklist** — instant invalidation of compromised certificates
- **Audit trail** — every PKI event logged with actor, timestamp, and description
- **CA private key never exposed** — stored server-side, never sent to frontend


---

## ⚠️ Disclaimer

This system is a **coursework prototype** built for academic purposes. It is not intended for use in a real clinical environment. The cryptographic implementations follow industry standards but the system has not undergone professional security auditing.