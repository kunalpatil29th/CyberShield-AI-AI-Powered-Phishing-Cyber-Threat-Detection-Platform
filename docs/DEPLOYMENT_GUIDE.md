# CyberShield AI — Production Deployment Guide (GitHub → Render → Vercel)

## 1. Push Code to GitHub (Never Commit `.env`)

1. Verify that `.env`, `backend/.env`, `frontend/.env`, and `*.db` are ignored:
   ```powershell
   git status
   ```
2. Commit and push to your GitHub repository:
   ```powershell
   git add .
   git commit -m "Prepare CyberShield AI for production deployment"
   git push -u origin main
   ```

---

## 2. Deploy Backend & PostgreSQL on Render

1. Open [Render Dashboard](https://dashboard.render.com) → **New +** → **Blueprint** (or **Web Service**).
2. Connect your GitHub repository. Render automatically detects `render.yaml` at the repository root:
   - **Database:** `cybershield-ai-db` (PostgreSQL)
   - **Web Service:** `cybershield-ai-api` (`rootDir: backend`)
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/api/v1/health`
3. Set `CORS_ORIGINS` initially to your planned Vercel URL (e.g., `https://cybershield-ai.vercel.app`), or update it right after Step 3.
4. Verify `JWT_SECRET_KEY` is auto-generated (≥ 32 chars) and `APP_ENV=production`.
5. After deploy completes, open `https://<your-render-service>.onrender.com/api/v1/health` and confirm:
   - `"status": "ok"`
   - `"ml_models_ready": true`

---

## 3. Deploy Frontend on Vercel

1. Open [Vercel Dashboard](https://vercel.com) → **Add New Project** → import your GitHub repository.
2. Configure Project Settings:
   - **Root Directory:** `frontend`
   - **Framework Preset:** `Vite`
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
3. Add Environment Variable:
   - `VITE_API_BASE_URL` = `https://<your-render-service>.onrender.com` *(no trailing slash)*
4. Deploy and copy your live Vercel URL (e.g., `https://cybershield-ai.vercel.app`).
5. Go back to Render → **Environment** → set `CORS_ORIGINS` = `https://cybershield-ai.vercel.app` (comma-separated if you also have a custom domain) and trigger a quick redeploy/restart.

---

## 4. Post-Deployment Verification Checklist

1. **Health Endpoint:** `GET https://<render-url>/api/v1/health` returns `200 OK` with `ml_models_ready: true`.
2. **Registration & Login:** Register a new account in the Vercel UI and sign in (confirms PostgreSQL + bcrypt + JWT + CORS).
3. **URL Scanner:** Submit `http://secure-login-verify-account.example.com/auth` and confirm XGBoost/Random Forest comparison + SHAP attribution render.
4. **Email Scanner:** Submit a plain-text email and confirm TF-IDF + Logistic Regression prediction renders.
5. **Persistence:** Open **Scan History** and **Dashboard**, refresh the page, and confirm scans persist in PostgreSQL.
