# PipeGuard — Secure Code Mentor

> Scan your GitHub projects for security holes and bugs, learn why they matter, and fix them with one reviewable Pull Request.

**Live site:** [https://pipeguard.kishantech.me](https://pipeguard.kishantech.me)

**PipeGuard** is a serverless Secure Code Mentor for full-stack Python developers. Built with Python 3.12, FastAPI, SQLAlchemy 2.0, Jinja2 + HTMX + Tailwind CSS, and Neon PostgreSQL, it analyses GitHub repositories statically across **7 pure-Python engines** (secrets, Python AST security, bug/quality hints, Dockerfile, GitHub Actions/compose/config hygiene, frontend basics, and OSV.dev dependencies), computes transparent **Security & Quality scores**, teaches every finding in the built-in **Security Academy**, and opens reviewable **auto-fix Pull Requests** on a new branch.

---

## Architecture

```mermaid
flowchart LR
    Browser["Browser<br/>(Jinja2 + HTMX + Tailwind + Chart.js)"] -->|Signed Cookie + CSRF| FastAPI["Vercel Serverless<br/>(api/index.py -> FastAPI)"]
    Webhook["GitHub Push Webhook"] -->|HMAC-SHA256<br/>X-Hub-Signature-256| FastAPI
    Cron["Vercel Daily Cron<br/>(02:00 UTC)"] -->|Bearer CRON_SECRET| FastAPI
    FastAPI -->|OAuth + Zipball API<br/>to /tmp (auto-deleted)| GitHub["GitHub REST API"]
    FastAPI -->|Single Batched POST<br/>/v1/querybatch| OSV["OSV.dev API"]
    FastAPI -->|NullPool + pool_pre_ping| Neon["Neon PostgreSQL<br/>(Pooled Connection)"]
```

---

## Screenshots

### Homepage
![PipeGuard Homepage — Secure Code Mentor](docs/screenshots/home.png)

### Security Scan
![PipeGuard Public Demo Scan with Security & Quality Scores](docs/screenshots/scan.png)

### Security Academy
![PipeGuard Security Academy with Guide, Filters & 65 Lessons](docs/screenshots/academy.png)

### My Projects
![PipeGuard My Projects Security Dashboard](docs/screenshots/projects.png)

### Auto-Fix Pull Request
![PipeGuard Auto-Fix Pull Request View](docs/screenshots/pr.png)

### Scan History
![PipeGuard Scan History View](docs/screenshots/history.png)

> Screenshot guidelines are documented in [`docs/screenshots/README.md`](docs/screenshots/README.md).

---

## Safety Model

- **Static analysis only:** PipeGuard never executes, imports, installs, or builds code from a scanned repository.
- **No raw secrets stored:** Detected secrets are replaced with masked previews (for example `AKIA****MPLE`) before storage or display.
- **Ephemeral archives:** GitHub zipballs are extracted inside temporary `/tmp` storage with zip-slip, symlink, and zip-bomb checks, then deleted immediately after scanning.
- **Least-privilege OAuth:** Login requests read-only `read:user` scope. Tokens are encrypted at rest with Fernet (AES-128-CBC + HMAC).
- **Isolated PRs:** Auto-fix changes never touch your default branch.

---

## How Auto-Fix PRs Work

1. After a scan completes, click **Review Auto-Fixes** on the project page.
2. PipeGuard generates unified diffs in memory for safe rules (Dockerfile `USER`/`HEALTHCHECK`/`ADD`→`COPY`/`:latest` TODO, `.gitignore` entries, pinned OSV dependency bumps, `yaml.safe_load`, Flask/Django debug off, `verify=True`, non-password weak hashes, `secrets`, `is None`, mutable defaults, `subprocess` list/`shell=False`, `requests` timeouts, CORS TODO). Every Python patch is validated with `ast.parse()`.
3. Review the full diff and select only the files you want.
4. Click **Enable Auto-Fix PRs** once to grant explicit GitHub write scope (`public_repo` or `repo`), then click **Create Pull Request**.
5. PipeGuard creates a brand-new branch named `pipeguard/fixes-<timestamp>` via the GitHub Git Data API, commits only your selected fixes, and opens a PR linking every relevant Academy lesson. If you lack write access, a downloadable `.diff` patch is offered instead.

---

## Score Badge Example

Score badges are **private by default** (`404`). Enable the badge on a project page to embed it in your repository README:

```markdown
[![PipeGuard Score](https://pipeguard.kishantech.me/badge/<project_id>.svg)](https://pipeguard.kishantech.me/repos/<project_id>)
```

---

## Features

- **GitHub OAuth Authentication & Encrypted Token Storage:** Starts with **read-only** `read:user` scope. Write scope (`public_repo` or `repo`) is requested **only** when you click **Enable Auto-Fix PRs**. Tokens are Fernet-encrypted at rest.
- **7 Pure-Python Static Analysis Engines (65 Rules, Zero External Binaries):**
  1. **Secrets Scanner (`app/rules/secret_rules.json` + Shannon Entropy):** AWS keys, GitHub tokens, Google API keys, Slack tokens, Stripe keys, PEM headers, JWTs, generic passwords. Raw secrets are **never** stored — only masked previews (`abcd****`).
  2. **Python AST Security Scanner:** `eval`/`exec`, `pickle`/`yaml.load`, `subprocess shell=True`, SQL injection, Jinja2 XSS, Flask/Django debug misconfigs, CORS wildcard+credentials, `verify=False`, weak hashes, insecure `random`, JWT flaws, `tempfile.mktemp`, open redirects, path traversal, `assert` auth, broad `except: pass`.
  3. **Python Bug & Quality Hints:** Unused imports, mutable defaults, bare except, `== None`, shadowed builtins, unreachable code, missing `await`, unclosed files, placeholder-less f-strings.
  4. **Dependency Scanner (OSV.dev):** Parses pinned `requirements.txt`, `package.json`, and `package-lock.json`, batches queries to `https://api.osv.dev/v1/querybatch`, enriches advisories with fixed versions, and continues gracefully if OSV times out.
  5. **Dockerfile Hardening:** Root `USER`, `:latest` tags, `ADD` vs `COPY`, `curl | sh`, secrets in `ENV`/`ARG`, missing `HEALTHCHECK`, `apt-get` hygiene, `EXPOSE 22`.
  6. **Config, GitHub Actions & docker-compose Hygiene:** Committed `.env`, missing `.gitignore` entries, unpinned deps, `pull_request_target` risks, `write-all` permissions, echoed secrets, unpinned actions, exposed DB ports.
  7. **Frontend Basics:** `innerHTML`/DOM XSS, inline handlers, missing CDN SRI, mixed content, JS `eval`, `localStorage` tokens.
- **Split Security & Quality Scoring (Library-Aware):** Headline score reflects security; quality hints can lower it by at most 5 points. Library/framework repos downgrade normal framework patterns by 1 level. Test/docs/examples findings count at most 25% penalty (max 3 pts) in a collapsed group.
- **Security Academy (`/academy`):** Lesson per rule with vulnerable vs secure code, OWASP Top 10, checklist, learning path, glossary (`/academy/glossary`), collapsible Guide & Legend, tooltips, search/filters, and browser-checked quizzes.
- **Auto-Fix Diff Preview & Safe PRs:** In-memory unified diffs verified with `ast.parse()`, optional downloadable `.diff`, structured GitHub error handling, and PR creation on a brand-new `pipeguard/fixes-<timestamp>` branch only after explicit click.
- **Per-Finding Status & Opt-In Score Badge:** Mark findings **Fixed** / **Ignored** / **Open**, and opt into a private-by-default SVG badge (`/badge/<project_id>.svg`).
- **Trust, Privacy & SEO:** `/privacy`, `/terms`, **Delete project**, **Disconnect GitHub & delete my data**, `robots.txt`, and `sitemap.xml` (private dashboards marked `noindex`).
- **Optional AI Mentor (OFF by default):** Activated only when `ANTHROPIC_API_KEY` is set; sends only rule text and masked snippets, labels output *"AI suggestion, review before use"*, and never auto-applies fixes.
- **Exports, Webhooks & Cron:** JSON export, printable HTML report, HMAC-SHA256 push webhooks, Vercel Cron (`GET /api/cron/run-queued`), `/health` (DB-independent), and `CRON_SECRET`-protected `/api/diagnostics`.

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12, FastAPI, Pydantic v2, httpx |
| Database & Migrations | SQLAlchemy 2.0 (`NullPool`, `pool_pre_ping=True`), Alembic, Neon PostgreSQL (SQLite for local dev/tests) |
| Frontend | Jinja2 (SSR), HTMX 2.0 (CDN), Tailwind CSS (CDN), Chart.js (CDN), Mermaid.js (CDN) |
| Auth & Security | Authlib (GitHub OAuth), Starlette `SessionMiddleware`, `cryptography` (Fernet), CSRF & CSP middleware |
| Hosting & CI | Vercel Serverless (`@vercel/python`) + Vercel Cron, GitHub Actions (`ruff` + `pytest`) |

---

## Local Setup (Windows PowerShell)

### 1. Clone & Create Virtual Environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

### 2. Configure Environment Variables

```powershell
Copy-Item .env.example .env
```

Generate cryptographic secrets for `.env`:

```powershell
# SECRET_KEY / WEBHOOK_SECRET / CRON_SECRET
python -c "import secrets; print(secrets.token_urlsafe(32))"

# FERNET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

### 3. Run Database Migrations

Migrations are never executed automatically on app startup. Run them manually:

```powershell
# Local SQLite (from .env)
.\.venv\Scripts\python.exe -m alembic upgrade head

# Or on Linux/macOS against Neon:
# chmod +x scripts/migrate.sh && ./scripts/migrate.sh
```

### 4. Start the Local Server

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

Or run locally with Docker (PostgreSQL + app):

```powershell
docker compose up --build
```

### 5. Lint, Format & Test

```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_URL` | Yes | Neon **pooled** PostgreSQL connection string (`postgresql://...?sslmode=require`) or SQLite URL for local dev |
| `GITHUB_CLIENT_ID` | Yes | OAuth App Client ID from GitHub Developer Settings |
| `GITHUB_CLIENT_SECRET` | Yes | OAuth App Client Secret from GitHub Developer Settings |
| `SECRET_KEY` | Yes | Long random string used to sign `SessionMiddleware` cookies |
| `FERNET_KEY` | Yes | 32-byte URL-safe base64 Fernet key for encrypting GitHub OAuth tokens at rest |
| `WEBHOOK_SECRET` | Yes | Shared secret used to verify GitHub `X-Hub-Signature-256` webhook headers |
| `CRON_SECRET` | Yes | Bearer token protecting `GET /api/cron/run-queued` (automatically sent by Vercel Cron when configured) |
| `BASE_URL` | Yes | Canonical public URL without trailing slash (e.g., `https://pipeguard.kishantech.me` or `http://localhost:8000`) |
| `ENVIRONMENT` | No | `development`, `production`, or `test` (enables `Secure` cookies and disables `/docs` in `production`) |
| `ANTHROPIC_API_KEY` | No | Optional. Leave unset to keep AI explanations completely OFF. |

See also: [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [LICENSE](LICENSE), and [docs/INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md).

---

## Creating the GitHub OAuth App

1. Open **GitHub Settings → Developer settings → OAuth Apps → New OAuth App**.
2. Set:
   - **Application name:** `PipeGuard`
   - **Homepage URL:** `https://pipeguard.kishantech.me` (or `http://localhost:8000` for local dev)
   - **Authorization callback URL:** `https://pipeguard.kishantech.me/auth/callback` (or `http://localhost:8000/auth/callback`)
3. Copy the **Client ID** and generate a **Client Secret**, then set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.

---

## Creating the Neon Database & Running Migrations

1. Create a free project at [neon.tech](https://neon.tech).
2. In the Neon dashboard, copy the **Pooled connection** string (includes `-pooler` in the hostname and `?sslmode=require`).
3. Run Alembic migrations from your local machine against Neon (Windows PowerShell):

```powershell
$env:DATABASE_URL="postgresql://<user>:<password>@<ep-xxx-pooler>.<region>.aws.neon.tech/neondb?sslmode=require"
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Or on Linux/macOS:

```bash
export DATABASE_URL="postgresql://<user>:<password>@<ep-xxx-pooler>.<region>.aws.neon.tech/neondb?sslmode=require"
./scripts/migrate.sh
```

---

## Deploying to Vercel

1. Push the repository to GitHub.
2. Import the project in the **Vercel Dashboard** (if PipeGuard lives in a subdirectory, set Vercel's **Root Directory** to `pipeguard`).
3. Add all environment variables from the table above (`DATABASE_URL`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SECRET_KEY`, `FERNET_KEY`, `WEBHOOK_SECRET`, `CRON_SECRET`, `BASE_URL=https://pipeguard.kishantech.me`, `ENVIRONMENT=production`).
4. Deploy. `vercel.json` routes all requests to `api/index.py`, bundles `app/**` (templates, static assets, rules), and registers the daily cron job at `/api/cron/run-queued`.

---

## Adding the Custom Subdomain (`pipeguard.kishantech.me`)

1. In Vercel **Project Settings → Domains**, add `pipeguard.kishantech.me`.
2. Vercel will show the exact DNS record required (typically a `CNAME` record pointing `pipeguard` to `cname.vercel-dns.com`).
3. Add that `CNAME` record in your DNS provider for `kishantech.me`.
4. Once SSL issues automatically, verify `BASE_URL=https://pipeguard.kishantech.me` and update your GitHub OAuth App callback URL to `https://pipeguard.kishantech.me/auth/callback`.

---

## Known Limitations

- **Serverless execution limits:** To stay well within Vercel Hobby function timeouts, repositories are capped at **25 MB zip size**, **1,500 scannable files**, and **500 KB per file** (skipping binaries and build/vendor folders).
- **Hobby Cron cadence:** Vercel Hobby limits Cron jobs to once per day (`0 2 * * *`), so push-triggered webhook scans can either wait for the daily cron or be executed immediately via the **Run Queued Scans** button on the repository page.
- **Pinned dependency manifests:** Dependency auditing checks pinned versions in `requirements.txt`, `package.json`, and `package-lock.json`; unpinned version ranges (`>=`, `*`) are skipped to avoid false positives.

---

## Future Roadmap

- Support for `pyproject.toml`, `poetry.lock`, `go.mod`, and `Cargo.toml` dependency graphs.
- SARIF 2.1.0 export and GitHub Pull Request check-run status comments.
- Custom user-defined secret/Dockerfile policy rules per organization.
- Diff-only PR scanning for large monorepos.

---

## Troubleshooting

- **`403 Invalid or missing CSRF token` on forms:** Ensure cookies are enabled and `BASE_URL` matches the URL you are visiting (`http://localhost:8000` locally, `https://pipeguard.kishantech.me` in production). When `ENVIRONMENT=production`, session cookies require HTTPS (`https_only=True`).
- **`ValueError` on startup in production:** `ENVIRONMENT=production` refuses to start unless `SECRET_KEY` is at least 16 non-default characters and `FERNET_KEY` is a valid 32-byte URL-safe base64 Fernet key.
- **GitHub OAuth `redirect_uri_mismatch`:** Confirm the GitHub OAuth App callback URL matches `{BASE_URL}/auth/callback` exactly (no trailing slash).
- **Neon SSL / connection errors:** Use Neon's **pooled** connection string (`-pooler` hostname) with `?sslmode=require` and run `alembic upgrade head` locally before deploying. If your Neon URL includes `channel_binding=require` and an older local libpq rejects it, remove `&channel_binding=require` while keeping `?sslmode=require`.
- **Demo scan returns `429 Too Many Requests`:** The public `/demo` endpoint allows 5 scans per hour per IP. Sign in with GitHub for unlimited repository scans.
