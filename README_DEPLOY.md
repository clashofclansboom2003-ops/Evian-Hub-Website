# Evian Hub — Permanent £0 Deployment Guide (No Trial Expiration)

Everything below can be done in Safari on your iPhone or iPad—no computer required.

## 1. Permanent £0 Services (No 30-Day Expiry)
- **Neon PostgreSQL (£0 Free Forever):** 1 GB storage, 100 compute hours/month, **never expires** and no credit card required.
- **Render Hobby Web Service (£0 Free Forever):** 750 free hours/month, automatic HTTPS, custom domains, GitHub auto-deploy. *(Spins down after 15 min of no visitors and wakes up in ~1 min on the next visit—it never shuts down permanently.)*
- **Resend (£0 Optional for Email):** 3,000 emails/month (100/day max) for verification & password reset emails.

## 2. Step-by-Step Setup
1. **Create your permanent Neon database:**
   - Sign up at **neon.tech** (no card required), create a project named `evian-hub`, and copy the **Connection String** (`postgresql://...`).
2. **Upload code to GitHub:**
   - Create a private GitHub repository named `evian-hub` and upload the contents of this folder.
3. **Deploy on Render:**
   - Sign up at **render.com** with GitHub (no card required).
   - Tap **New + → Web Service** (or **Blueprint** to auto-read `render.yaml`) and select your `evian-hub` repository.
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
4. **Set Environment Variables in Render:**
   - `DATABASE_URL` = your Neon `postgresql://...` connection string
   - `EVIAN_ENV` = `production`
   - `EVIAN_SECRET_KEY` = any long random secret string
   - `EVIAN_ADMIN_BOOTSTRAP_TOKEN` = a secret phrase you choose to create your first Admin account
   - `APP_BASE_URL` = your Render URL (e.g. `https://evian-hub.onrender.com`)
5. **Create Your First Administrator Account:**
   Send one `POST` request to `https://YOUR-SITE/api/auth/bootstrap-admin` with:
   ```json
   {
     "username": "YourAdminName",
     "email": "you@example.com",
     "password": "YourStrongPassword123!",
     "bootstrap_token": "YOUR_EVIAN_ADMIN_BOOTSTRAP_TOKEN"
   }
   ```
   Once created, this endpoint locks itself permanently.
