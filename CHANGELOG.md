# Changelog

All notable changes to PipeGuard are documented in this file.

## [2.3.0] - 2026-12-23 (Batch 4: Trust, Reliability, Dogfooding & Docs)
- Added `/privacy`, `/terms`, demo scan authorization notice, **Delete project**, and **Disconnect GitHub & delete my data** controls.
- Added graceful partial-scan notices for huge repos (>1,500 files), empty-repo handling, rate-limit messaging, and OSV timeout fallback warnings.
- Added SHA-pinned dogfooding GitHub Actions workflow (`.github/workflows/ci.yml`) and `scripts/self_scan.py`.
- Added `robots.txt`, `sitemap.xml`, and `noindex` tags on private dashboards/project pages.
- Added optional `ANTHROPIC_API_KEY` mentor helper (strictly OFF by default).
- Added `SECURITY.md`, `LICENSE` (MIT), `CONTRIBUTING.md`, `docs/INTERVIEW_NOTES.md`, and screenshot placeholders.

## [2.2.0] - 2026-12-23 (Batch 3: Finding Status, PR Errors & Badge)
- Added per-finding **Fixed / Ignored / Open** status controls (`0003_batch3_status_and_badge`).
- Added `ast.parse()` guard and per-rule tests for every safe Python autofix.
- Added structured `GitHubPRError` handling and downloadable `.diff` fallback (`POST /repos/{id}/autofix.diff`).
- Added committed-secret rotation/history-rewrite remediation guidance and human-review fix examples.
- Added opt-in private-by-default SVG score badge (`GET /badge/{project_id}.svg`).

## [2.1.0] - 2026-12-23 (Batch 2: Academy UX & Glossary)
- Added collapsible Guide & Legend, tooltips on severity/CWE/OWASP/Auto-fix badges, search and filters, and `/academy/glossary`.
- Added browser-only quiz score persistence, dismissible **Start in 3 steps** onboarding panel, and dashboard progress counters.

## [2.0.0] - 2026-12-22 (Batch 1 & Secure Code Mentor)
- Rebranded to **PipeGuard — Secure Code Mentor** with generated OG image and favicon.
- Added 65 static rules, Security Academy, split Security/Quality scoring with library-mode tuning, stack detection, and auto-fix PR preview.
