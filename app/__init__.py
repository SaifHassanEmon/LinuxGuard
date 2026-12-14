"""Flask application factory for the User Account & Permission Management System."""

from __future__ import annotations

import hmac
import secrets
from typing import Any

from flask import Flask, abort, g, jsonify, render_template, request, session

from app import database
from app.config import Config
from app.decorators import load_current_user
from app.routes import register_blueprints
from app.services.safety_guard import ensure_non_root_process


def _generate_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def create_app(config_object: type[Any] | dict[str, Any] | None = None) -> Flask:
    """Create and configure the UAPMS Flask application."""
    ensure_non_root_process()

    app = Flask(__name__)
    app.config.from_object(Config)
    if isinstance(config_object, dict):
        app.config.update(config_object)
    elif config_object is not None:
        app.config.from_object(config_object)

    app.config.setdefault("CSRF_ENABLED", not app.config.get("TESTING", False))

    database.init_app(app)
    register_blueprints(app)

    @app.before_request
    def _before_request() -> None:
        load_current_user()
        if (
            app.config.get("CSRF_ENABLED", True)
            and request.method in {"POST", "PUT", "PATCH", "DELETE"}
        ):
            expected = session.get("_csrf_token") or ""
            provided = (
                request.form.get("csrf_token")
                or request.headers.get("X-CSRF-Token")
                or ""
            )
            if not expected or not hmac.compare_digest(expected, provided):
                abort(400, description="Invalid or missing CSRF token.")

    @app.context_processor
    def _inject_template_context() -> dict[str, Any]:
        return {
            "current_user": getattr(g, "current_user", None),
            "current_permissions": getattr(g, "current_permissions", set()),
            "csrf_token": _generate_csrf_token,
            "test_prefix": app.config.get("TEST_ACCOUNT_PREFIX", "uapms_"),
        }

    @app.errorhandler(400)
    def _bad_request(err):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"error": str(err.description)}), 400
        return render_template("login.html", error=str(err.description)), 400

    @app.errorhandler(403)
    def _forbidden(_err):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"error": "Forbidden"}), 403
        return (
            render_template(
                "dashboard.html",
                stats={},
                recent_audits=[],
                recent_logins=[],
                error_banner="Access denied: your role does not have permission for that action.",
            ),
            403,
        )

    return app
