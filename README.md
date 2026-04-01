# IAM Cloud Security System

A production-grade Identity and Access Management (IAM) system built with Python,
FastAPI, JWT, RBAC, ABAC, and PostgreSQL.

## Features

- Argon2id password hashing (NIST SP 800-63B recommended)
- JWT authentication with dual-key access/refresh token rotation
- Refresh token family rotation with theft detection
- TOTP-based MFA with encrypted seeds at rest
- Role-Based Access Control (RBAC) with fine-grained permissions
- Attribute-Based Access Control (ABAC) — time, IP, MFA context rules
- Hash-chained tamper-evident audit logging (blockchain-style)
- Geo-IP anomaly detection (impossible travel alerts)
- Sliding window rate limiting per endpoint
- Full OWASP security headers (HSTS, CSP, X-Frame-Options, etc.)
- Account lockout after failed attempts with automatic unlock
- HashiCorp Vault ready for secrets management

## Tech Stack

Python · FastAPI · PostgreSQL · Redis · SQLAlchemy · Alembic · JWT · Argon2id · TOTP

## Quick Start

### 1. Clone and setup environment
git clone https://github.com/yourname/iam-cloud-security
cd iam-cloud-security
conda create -n iam-project python=3.11
conda activate iam-project
pip install -r requirements.txt

### 2. Configure environment
cp .env.example .env
# Edit .env with your values

### 3. Start services
docker-compose up -d db redis

### 4. Run migrations
alembic upgrade head

### 5. Seed roles and permissions
python -m app.seed

### 6. Start server
uvicorn app.main:app --reload --port 8888

### 7. Open API docs
http://127.0.0.1:8888/docs

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /auth/register | Register new user |
| POST | /auth/login | Login with JWT response |
| POST | /auth/refresh | Rotate refresh token |
| POST | /auth/logout | Blacklist token |
| GET  | /auth/me | Get current user + permissions |
| GET  | /auth/mfa/setup | Generate TOTP QR code |
| POST | /auth/mfa/verify | Enable MFA |
| GET  | /rbac/roles | List all roles |
| POST | /rbac/roles | Create role |
| POST | /rbac/permissions | Create permission |
| POST | /rbac/assign-role | Assign role to user |
| GET  | /audit/logs | View audit log |
| GET  | /audit/verify | Verify chain integrity |

## Running Tests
pytest tests/ -v

## Security Highlights

This system goes beyond standard cloud IAM implementations with:
- Argon2id instead of bcrypt for password hashing
- Refresh token family rotation detects token theft
- Hash-chained audit log detects any tampering
- ABAC layer adds context-aware authorization on top of RBAC
- Geo-IP anomaly detection flags impossible travel