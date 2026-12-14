"""Blueprint registration for the UAPMS web interface."""

from __future__ import annotations

from flask import Flask


def register_blueprints(app: Flask) -> None:
    """Import and register all route blueprints on the Flask app."""
    from app.routes.auth_routes import auth_bp
    from app.routes.dashboard_routes import dashboard_bp
    from app.routes.group_routes import groups_bp
    from app.routes.monitoring_routes import monitoring_bp
    from app.routes.permission_routes import permissions_bp
    from app.routes.policy_routes import policies_bp
    from app.routes.rbac_routes import rbac_bp
    from app.routes.user_routes import users_bp

    for bp in (
        auth_bp,
        dashboard_bp,
        users_bp,
        groups_bp,
        rbac_bp,
        policies_bp,
        permissions_bp,
        monitoring_bp,
    ):
        app.register_blueprint(bp)
