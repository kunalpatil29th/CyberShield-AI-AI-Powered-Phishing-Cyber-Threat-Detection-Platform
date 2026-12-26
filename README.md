# CyberShield AI — AI-Powered Phishing & Cyber Threat Detection Platform

CyberShield AI is a production-style, static-analysis cybersecurity platform for detecting phishing URLs and phishing emails using **Random Forest**, **XGBoost**, **TF-IDF**, and **SHAP** explainable AI, backed by **FastAPI** and **PostgreSQL** with a **React + Vite + Tailwind CSS** dashboard.

---

## Tech Stack

- **Frontend:** React, Vite, Tailwind CSS, Axios, Lucide React, Recharts, Vitest
- **Backend:** Python 3.12, FastAPI, Uvicorn, SQLAlchemy, Alembic, Pydantic, Pytest
- **ML & XAI:** Scikit-learn (Random Forest, TF-IDF, Logistic Regression), XGBoost, Pandas, NumPy, SHAP
- **Database & Auth:** PostgreSQL, JWT, bcrypt, sliding-window rate limiting
- **Deployment:** Render (Backend + PostgreSQL via `render.yaml`) & Vercel (Frontend via `frontend/vercel.json`)

---

## Project Structure

```text
.
├── docs/                  # Architecture, requirements, API design, DB setup, 20-day plan
├── backend/
│   ├── alembic/           # Alembic schema migrations
│   ├── app/
│   │   ├── api/v1/        # Versioned FastAPI routers (health, auth, users)
│   │   ├── core/          # Env-backed Pydantic settings & bcrypt/JWT security
│   │   ├── crud/          # SQLAlchemy CRUD repository layer
│   │   ├── db/            # ORM models, session management & DB exceptions
│   │   ├── schemas/       # Pydantic v2 validation schemas
│   │   ├── services/      # Business logic layer
│   │   └── main.py        # FastAPI app factory, CORS & error handlers
│   ├── tests/             # Pytest suite (health, auth, database & CRUD)
│   ├── alembic.ini
│   ├── .env.example
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/           # Axios client
│   │   ├── test/          # Vitest setup
│   │   ├── App.jsx
│   │   └── App.test.jsx
│   ├── .env.example
│   ├── package.json
│   └── vite.config.js
├── .gitignore
└── README.md
```

---

## Local Setup & Run Commands (PowerShell)

### 1. Backend Setup (`backend/`)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Database setup & PostgreSQL migration guide: [docs/DATABASE_SETUP.md](docs/DATABASE_SETUP.md)
- Health check: `http://127.0.0.1:8000/api/v1/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### 2. Frontend Setup (`frontend/`)

Open a second PowerShell terminal in the project root:

```powershell
cd frontend
npm install
Copy-Item .env.example .env
npm run dev
```

- Frontend URL: `http://127.0.0.1:5173`

### 3. Running Tests

```powershell
# Backend tests (from backend/)
.\.venv\Scripts\python.exe -m pytest

# Frontend tests (from frontend/)
npm test
```

---

## Production Deployment (Render & Vercel)

- **Render Blueprint:** [`render.yaml`](render.yaml) configures `cybershield-ai-api` (FastAPI + Alembic migrations) and `cybershield-ai-db` (PostgreSQL).
- **Vercel Config:** [`frontend/vercel.json`](frontend/vercel.json) configures SPA routing and security headers.
- **Step-by-step Guide:** See [`docs/DEPLOYMENT_GUIDE.md`](docs/DEPLOYMENT_GUIDE.md) for GitHub push, Render env vars (`CORS_ORIGINS`, `JWT_SECRET_KEY`, `DATABASE_URL`), Vercel `VITE_API_BASE_URL`, and post-deploy verification.
- **Security Note:** Never commit `.env`, `backend/.env`, or `frontend/.env` files.

---

## Security & Safety Principles

- Submitted URLs and email bodies/attachments are **never** fetched, opened, rendered, or executed.
- Secrets (`JWT_SECRET_KEY`, `DATABASE_URL`, `CORS_ORIGINS`) are managed strictly via environment variables (`.env` files are gitignored).
- All ML metrics and predictions are generated strictly from trained models on documented datasets.
