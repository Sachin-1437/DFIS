#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# --- Local development defaults (development ONLY) -------------------------
# Enables the Sign Up form end-to-end: the backend serves
# registration_enabled=true from GET /api/auth/config only when the
# environment is a recognized non-production one AND this flag is truthy.
# Production / unknown environments still fail closed regardless of these
# defaults (is_registration_enabled() checks the environment first), and an
# operator can override either value by exporting them before running this
# script.
export DFIS_ENV="${DFIS_ENV:-development}"
export DFIS_REGISTRATION_ENABLED="${DFIS_REGISTRATION_ENABLED:-1}"
# --------------------------------------------------------------------------

cd "$ROOT/backend"
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 &
cd "$ROOT/frontend"
npm install
npm run dev
