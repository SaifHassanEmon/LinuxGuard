"""Application entry point for running UAPMS as a non-root Ubuntu WSL user."""

from __future__ import annotations

import os

from app import create_app
from app.services.safety_guard import ensure_non_root_process

if __name__ == "__main__":
    ensure_non_root_process()
    app = create_app()
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") in {"1", "true", "True"}
    app.run(host=host, port=port, debug=debug)
