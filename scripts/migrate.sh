#!/usr/bin/env bash
set -euo pipefail

# Run Alembic migrations manually from your local machine against DATABASE_URL (e.g., Neon).
# Usage: DATABASE_URL="postgresql://..." ./scripts/migrate.sh
echo "Running Alembic migrations against configured DATABASE_URL..."
alembic upgrade head
echo "Migrations complete."
