"""Flask route decorators for authentication and Role-Based Access Control."""

from __future__ import annotations

from functools import wraps
from typing import Callable

from flask import abort, current_app, g, jsonify, redirect, request, session, url_for

from app.database import get_db
from app.services.auth_service import get_user_by_id, get_user_permissions


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.is_json


def load_current_user():
    """Populate g.current_user and g.current_permissions from the active session."""
    if getattr(g, "_user_loaded", False):
        return g.current_user

    g._user_loaded = True
    g.current_user = None
    g.current_permissions = set()

    user_id = session.get("user_id")
    if not user_id:
        return None

    conn = get_db()
    user = get_user_by_id(conn, int(user_id))
    if user is None or not user["is_active"]:
        session.clear()
        return None

    g.current_user = user
    g.current_permissions = get_user_permissions(conn, int(user_id))
    return user


def _unauthorized_response():
    if _wants_json():
        return jsonify({"error": "Authentication required."}), 401
    if "auth.login" in current_app.view_functions:
        return redirect(url_for("auth.login", next=request.path))
    abort(401)


def _forbidden_response(message: str):
    if _wants_json():
        return jsonify({"error": message}), 403
    abort(403)


def login_required(view: Callable) -> Callable:
    """Require an authenticated, active application user session."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = load_current_user()
        if user is None:
            return _unauthorized_response()
        return view(*args, **kwargs)

    return wrapped


def permission_required(permission_code: str) -> Callable:
    """Require that the authenticated user's role grants `permission_code`."""

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = load_current_user()
            if user is None:
                return _unauthorized_response()
            if permission_code not in g.current_permissions:
                return _forbidden_response(
                    f"Missing required permission: {permission_code}"
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


def role_required(*role_names: str) -> Callable:
    """Require that the authenticated user holds one of `role_names`."""

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = load_current_user()
            if user is None:
                return _unauthorized_response()
            if user["role_name"] not in role_names:
                return _forbidden_response(
                    f"Role '{user['role_name']}' is not authorized for this action."
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator
