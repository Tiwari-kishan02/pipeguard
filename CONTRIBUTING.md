# Contributing to PipeGuard

Thanks for helping improve PipeGuard!

## Local Setup (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

## Checks Before Opening a Pull Request
```powershell
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/self_scan.py
```

## Safety Rules
- Never commit `.env` files, real tokens, or raw secret samples (use obvious documentation-only fake placeholders).
- Never execute or import code from scanned repositories — keep all analysis strictly static.
- Keep dependencies pure-Python and lightweight so the Vercel serverless bundle stays small.
