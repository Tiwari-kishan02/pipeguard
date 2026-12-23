# PipeGuard — Interview Notes

## 2-Minute Project Pitch
"PipeGuard is a serverless **Secure Code Mentor** for GitHub built with FastAPI, HTMX, SQLAlchemy, Alembic, and Neon PostgreSQL, deployed live on `pipeguard.kishantech.me`. A developer signs in with read-only GitHub OAuth, connects a repository, and PipeGuard downloads the zipball into ephemeral `/tmp` storage, runs **65 static rules** across Python AST security, code quality, secrets, Dockerfiles, GitHub Actions, docker-compose, frontend XSS/SRI, and OSV.dev dependencies, and returns a split **Security / Quality score** in under 30 seconds. Every finding links to an interactive **Security Academy** lesson with vulnerable vs secure code and a browser-checked quiz. When safe fixes exist, PipeGuard generates in-memory unified diffs verified with `ast.parse()` and—only after explicit user opt-in and review—opens a Pull Request on a new `pipeguard/fixes-<timestamp>` branch."

## Key Architecture Decisions & Trade-offs
- **Why serverless (Vercel Python + Neon PostgreSQL) instead of Celery/Redis workers?**
  Zero idle hosting cost, simple ops on a Hobby tier, and fast cold starts using `NullPool` + lazy SQLAlchemy engine initialization. Trade-off: scans must complete inside ~30s, so hard caps apply (25 MB zip, 1,500 files, 500 KB/file, partial-scan warnings for huge repos).
- **Why static analysis only (no Docker builds or `pip install`)?**
  Untrusted repositories can contain malicious `setup.py` or post-install scripts. Using Python's `ast` module, regex, config parsers, and OSV.dev eliminates remote code execution risk inside the scanner itself.
- **Why Pull Requests on a new branch instead of pushing to `main`?**
  Protects the default branch, forces human code review, and lets CI/tests verify every change. Write scope (`public_repo` / `repo`) is requested only after the user clicks **Enable auto-fix PRs**; otherwise login stays read-only (`read:user`).
- **Why split Security vs Quality scoring + library mode?**
  Frameworks like `pallets/flask` legitimately use dynamic loaders and `Markup`. Separating quality hints (max 5-point impact), capping test/docs penalties (≤25%, max 3 pts), and downgrading library-normal patterns avoids noisy false-positive F grades while still letting real leaked keys drop the score below 40.
- **Why server-rendered Jinja2 + HTMX instead of a SPA?**
  Smaller bundle, zero Node build pipeline, fast SSR for SEO on Academy lessons, and progressive enhancement with minimal JS.

## Likely Interview Questions & Short Answers
1. **How do you prevent secrets from leaking inside PipeGuard?**
   Raw secrets found during scans are never persisted—only masked previews (e.g. `AKIA****MPLE`). User OAuth tokens are encrypted at rest with Fernet, cookies are `HttpOnly`/`SameSite=Lax`/`Secure` in production, and startup refuses default keys in production.
2. **How do you handle zip-slip and zip-bomb attacks?**
   `zip_fetcher.py` rejects POSIX symlinks, absolute/`..` paths, verifies `target.is_relative_to(dest_resolved)`, skips binaries, and enforces both declared and streaming uncompressed byte limits before extraction completes.
3. **What happens if a user lacks PR write permission?**
   `create_autofix_pull_request()` maps GitHub HTTP errors to structured `GitHubPRError` codes (`no_write_access`, `rate_limited`, `expired_token`, `conflict`, `branch_exists`) and offers a downloadable `.diff` patch.
4. **How did you debug the production Vercel 500?**
   Added DB-independent `/health` and `CRON_SECRET`-protected `/api/diagnostics`, reproduced locally in a clean production venv, and found Vercel's `uv` builder ignored `requirements.txt` when `pyproject.toml` was present. Ignoring `pyproject.toml` in `.vercelignore` and removing redundant catch-all rewrites fixed deployment cleanly.
