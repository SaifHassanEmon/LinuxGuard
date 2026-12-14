"""Password policy configuration and Linux aging enforcement routes."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.database import get_db
from app.decorators import permission_required
from app.services.password_service import (
    PolicyValidationError,
    activate_policy,
    apply_linux_password_and_aging,
    create_policy,
    get_active_policy,
    list_policies,
)
from app.services.safety_guard import SafetyViolationError
from app.services.user_service import list_managed_users

policies_bp = Blueprint("policies", __name__)


@policies_bp.route("/policies", methods=["GET"])
@permission_required("policies.read")
def index():
    conn = get_db()
    return render_template(
        "policies.html",
        policies=list_policies(conn),
        active_policy=get_active_policy(conn),
        users=list_managed_users(conn),
    )


@policies_bp.route("/policies/create", methods=["POST"])
@permission_required("policies.manage")
def create():
    conn = get_db()
    try:
        create_policy(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            name=request.form.get("name", ""),
            min_length=request.form.get("min_length", 10, type=int),
            require_uppercase=bool(request.form.get("require_uppercase")),
            require_lowercase=bool(request.form.get("require_lowercase")),
            require_digit=bool(request.form.get("require_digit")),
            require_special=bool(request.form.get("require_special")),
            max_age_days=request.form.get("max_age_days", 90, type=int),
            min_age_days=request.form.get("min_age_days", 1, type=int),
            warn_days=request.form.get("warn_days", 7, type=int),
            max_failed_attempts=request.form.get("max_failed_attempts", 5, type=int),
            activate=bool(request.form.get("activate")),
            ip_address=request.remote_addr,
        )
        flash("Password policy created.", "success")
    except (ValueError, sqlite3.IntegrityError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("policies.index"))


@policies_bp.route("/policies/<int:policy_id>/activate", methods=["POST"])
@permission_required("policies.manage")
def activate(policy_id: int):
    conn = get_db()
    try:
        policy = activate_policy(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            policy_id=policy_id,
            ip_address=request.remote_addr,
        )
        flash(f"Activated policy '{policy['name']}'.", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("policies.index"))


@policies_bp.route("/policies/enforce", methods=["POST"])
@permission_required("policies.manage")
def enforce():
    conn = get_db()
    username = request.form.get("username", "")
    new_password = request.form.get("new_password", "").strip() or None
    try:
        result = apply_linux_password_and_aging(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            username=username,
            password=new_password,
            ip_address=request.remote_addr,
        )
        flash(
            f"Enforced '{result['policy_name']}' on '{result['username']}' "
            f"(expires {result['password_expires_at']}).",
            "success",
        )
    except (SafetyViolationError, PolicyValidationError, ValueError, RuntimeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("policies.index"))
