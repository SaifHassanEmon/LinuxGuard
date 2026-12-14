#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
  echo "ERROR: Do not run setup_wsl.sh or the Flask application as root." >&2
  exit 1
fi

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "==> Project directory: $PROJECT_DIR"
mkdir -p data sandbox_files

if [ ! -d ".venv" ]; then
  echo "==> Creating Python virtual environment (.venv)..."
  python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "==> Installing Python dependencies..."
pip install -r requirements.txt

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "==> Created .env from .env.example (update SECRET_KEY before use)."
fi

echo "==> Initializing SQLite database..."
python scripts/init_db.py

echo ""
echo "Setup complete."
echo "Next steps:"
echo "  1. Review config/sudoers_uapms.example and optionally install least-privilege sudoers:"
echo "       sudo visudo -f /etc/sudoers.d/uapms"
echo "     Then set UAPMS_USE_SUDO=true in .env when ready to manage real uapms_* accounts."
echo "  2. Start the server (non-root):"
echo "       source .venv/bin/activate && python run.py"
