# CyberShield AI — Database Setup & Migration Guide

**Engine:** PostgreSQL 15+ (Production / Render) with `SQLAlchemy 2.0` + `psycopg 3`  
**Local Fallback:** SQLite (`sqlite:///./cybershield_local.db`) for zero-install local development  
**Migrations:** Alembic (`backend/alembic/`)

---

## 1. Core Database Schema (6 Entities)

| Table | ORM Class | Primary Key | Foreign Keys & Relationships |
| :--- | :--- | :--- | :--- |
| `users` | `User` | `id` (`UUID str`) | Parent of `url_scans`, `email_scans`, `scan_results`, `scan_history`, `security_reports` |
| `url_scans` | `URLScan` | `id` (`UUID str`) | `user_id -> users.id (CASCADE)`; 1:1 with `ScanResult` |
| `email_scans` | `EmailScan` | `id` (`UUID str`) | `user_id -> users.id (CASCADE)`; 1:1 with `ScanResult` |
| `scan_results` | `ScanResult` | `id` (`UUID str`) | `user_id -> users.id (CASCADE)`, `url_scan_id -> url_scans.id (CASCADE)`, `email_scan_id -> email_scans.id (CASCADE)` |
| `scan_history` | `ScanHistory` | `id` (`UUID str`) | `user_id -> users.id (CASCADE)`, `scan_result_id -> scan_results.id (CASCADE)` |
| `security_reports` | `SecurityReport` | `id` (`UUID str`) | `user_id -> users.id (CASCADE)`, `scan_result_id -> scan_results.id (SET NULL)` |

### Security Guarantees
- **No plaintext passwords:** `User.hashed_password` stores only salted `bcrypt` hashes created via `hash_password()`.
- **PostgreSQL JSONB support:** Structured feature dictionaries, SHAP explanations, and report summaries use `JSON().with_variant(JSONB(), "postgresql")`.
- **Single-source constraint:** `scan_results` enforces a check constraint requiring exactly one of `url_scan_id` or `email_scan_id` to be non-null.

---

## 2. PostgreSQL Local Setup (Windows / PowerShell)

1. Install PostgreSQL 15+ and create a dedicated database and user:

```sql
CREATE USER cybershield_user WITH PASSWORD 'replace_with_strong_password';
CREATE DATABASE cybershield_ai OWNER cybershield_user;
```

2. Update `backend/.env` with your PostgreSQL connection string:

```env
DATABASE_URL=postgresql+psycopg://cybershield_user:replace_with_strong_password@localhost:5432/cybershield_ai
```

*(Note: `resolve_database_url()` also automatically upgrades standard `postgres://` or `postgresql://` URLs from Render into `postgresql+psycopg://`.)*

---

## 3. Running Alembic Migrations

Run all commands from inside `backend/`:

```powershell
cd "c:\Users\kunal\Desktop\CyberShield AI – AI-Powered Phishing & Cyber Threat Detection Platform\backend"
.\.venv\Scripts\Activate.ps1

# Apply all migrations up to latest revision
alembic upgrade head

# Check current migration revision
alembic current

# Roll back one migration (if needed)
alembic downgrade -1

# Generate a new migration after editing ORM models
alembic revision --autogenerate -m "describe_change"
```

---

## 4. Verifying Connectivity & CRUD Tests

1. **API Health Check (`GET /api/v1/health`):** Reports `database_connected` and `database_dialect` (`postgresql` or `sqlite`) via a live `SELECT 1` probe.
2. **Automated Pytest Suite:**

```powershell
cd "c:\Users\kunal\Desktop\CyberShield AI – AI-Powered Phishing & Cyber Threat Detection Platform\backend"
.\.venv\Scripts\python.exe -m pytest tests\test_database.py -v
```
