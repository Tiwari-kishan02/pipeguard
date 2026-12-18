# PipeGuard Deployment Checklist

Follow these steps in order after cloning/opening `C:\dev\pipeguard`. Never commit `.env` or `C:\dev\pipeguard-prod-keys.txt`.

## 1. Create GitHub Repository & Push Code

1. Create a new empty repository on GitHub named `pipeguard` (do **not** initialize with README or `.gitignore`).
2. Copy the repository HTTPS URL, e.g. `https://github.com/<your-username>/pipeguard.git`.
3. Run from `C:\dev\pipeguard` in PowerShell:

```powershell
git remote add origin https://github.com/<your-username>/pipeguard.git
git branch -M main
git push -u origin main
```

4. *(Optional)* Update the footer placeholder link (`https://github.com/YOUR_USERNAME/pipeguard`) in `app/templates/base.html` to point to your real repo URL, then commit and push.

## 2. Create Neon PostgreSQL Database & Run Migrations

1. Sign in at [neon.tech](https://neon.tech) and create a new project named `pipeguard`.
2. In the Neon dashboard, copy the **Pooled connection** string (contains `-pooler` in the hostname and `?sslmode=require`).
3. Run Alembic migrations from PowerShell in `C:\dev\pipeguard`:

```powershell
$env:DATABASE_URL="postgresql://<user>:<password>@<ep-xxx-pooler>.<region>.aws.neon.tech/neondb?sslmode=require"
.\.venv\Scripts\python.exe -m alembic upgrade head
```

4. Confirm tables exist in Neon (`users`, `repositories`, `scans`, `findings`, `rate_limits`, `alembic_version`).
5. Clear the temporary session variable if desired:

```powershell
Remove-Item Env:DATABASE_URL
```

## 3. Create GitHub OAuth App

1. Open **GitHub → Settings → Developer settings → OAuth Apps → New OAuth App**.
2. Fill in:
   - **Application name:** `PipeGuard`
   - **Homepage URL:** `https://pipeguard.kishantech.me`
   - **Authorization callback URL:** `https://pipeguard.kishantech.me/auth/callback`
3. Click **Register application**.
4. Copy the **Client ID** and click **Generate a new client secret** to copy the **Client Secret** (save both securely; GitHub only shows the secret once).

## 4. Deploy to Vercel

1. Sign in at [vercel.com](https://vercel.com) → **Add New → Project**.
2. Import your `pipeguard` GitHub repository (leave **Framework Preset** as `Other`).
3. Under **Environment Variables**, add every key below (set for **Production**):

| Variable | Value Source |
| --- | --- |
| `DATABASE_URL` | Neon **Pooled** connection string (`?sslmode=require`) |
| `GITHUB_CLIENT_ID` | GitHub OAuth App → Client ID |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth App → Client Secret |
| `SECRET_KEY` | `C:\dev\pipeguard-prod-keys.txt` |
| `FERNET_KEY` | `C:\dev\pipeguard-prod-keys.txt` |
| `WEBHOOK_SECRET` | `C:\dev\pipeguard-prod-keys.txt` |
| `CRON_SECRET` | `C:\dev\pipeguard-prod-keys.txt` |
| `BASE_URL` | `https://pipeguard.kishantech.me` |
| `ENVIRONMENT` | `production` |

4. Click **Deploy**.
5. Note: `vercel.json` routes all requests to `api/index.py`, bundles `app/**`, and schedules the daily cron at `/api/cron/run-queued` (`0 2 * * *`).

## 5. Add Custom Subdomain (`pipeguard.kishantech.me`)

1. In Vercel → **Project Settings → Domains**, add `pipeguard.kishantech.me`.
2. In your DNS provider for `kishantech.me`, create the exact DNS record Vercel displays (typically a `CNAME` record for `pipeguard` → `cname.vercel-dns.com`).
3. Wait for DNS propagation and automatic HTTPS certificate provisioning in Vercel.

## 6. Post-Deploy Verification

1. Open `https://pipeguard.kishantech.me/health` → confirm `{"status":"ok","database":"connected"}`.
2. Open `https://pipeguard.kishantech.me/` → confirm landing page and footer render cleanly.
3. Open `https://pipeguard.kishantech.me/how-it-works` → confirm Mermaid diagram renders.
4. Open `https://pipeguard.kishantech.me/demo` → run a test scan against `https://github.com/pallets/flask`.
5. Click **Login with GitHub** → confirm OAuth redirects to `/auth/callback` and lands on `/dashboard`.
6. Connect one repository and click **Scan Now**.
7. *(Optional)* Configure a GitHub Push Webhook on a connected repo:
   - **Payload URL:** `https://pipeguard.kishantech.me/webhooks/github`
   - **Content type:** `application/json`
   - **Secret:** `WEBHOOK_SECRET` from `C:\dev\pipeguard-prod-keys.txt`
   - **Events:** Just the `push` event
   - Verify GitHub's `ping` delivery returns HTTP `200`.
8. Check Vercel → **Settings → Cron Jobs** to confirm `/api/cron/run-queued` is registered.
