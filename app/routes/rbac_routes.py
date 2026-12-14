"""Role-Based Access Control (RBAC) management routes."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.database import get_db
from app.decorators import permission_required
from app.services.auth_service import (
    create_app_user,
    list_app_users,
    list_roles_with_permissions,
    set_app_user_active,
    update_role_permissions,
)

rbac_bp = Blueprint("rbac", __name__)


@rbac_bp.route("/rbac", methods=["GET"])
@permission_required("rbac.read")
def index():
    conn = get_db()
    roles, permissions = list_roles_with_permissions(conn)
    return render_template(
        "rbac.html",
        app_users=list_app_users(conn),
        roles=roles,
        permissions=permissions,
    )


@rbac_bp.route("/rbac/users/create", methods=["POST"])
@permission_required("rbac.manage")
def create_operator():
    conn = get_db()
    username = request.form.get("username", "")
    email = request.form.get("email", "")
    full_name = request.form.get("full_name", "")
    password = request.form.get("password", "")
    role_id = request.form.get("role_id", type=int)

    try:
        if not role_id:
            raise ValueError("Please select a role.")
        create_app_user(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            role_id=role_id,
            ip_address=request.remote_addr,
        )
        flash(f"Application user '{username}' created.", "success")
    except (ValueError, sqlite3.IntegrityError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("rbac.index"))


@rbac_bp.route("/rbac/users/<int:target_user_id>/toggle", methods=["POST"])
@permission_required("rbac.manage")
def toggle_user(target_user_id: int):
    conn = get_db()
    active = request.form.get("active", "1") == "1"
    try:
        set_app_user_active(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            target_user_id=target_user_id,
            active=active,
            ip_address=request.remote_addr,
        )
        flash("Application user status updated.", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("rbac.index"))


@rbac_bp.route("/rbac/roles/<int:role_id>/permissions", methods=["POST"])
@permission_required("rbac.manage")
def update_permissions(role_id: int):
    conn = get_db()
    permission_codes = request.form.getlist("permissions")
    try:
        update_role_permissions(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            role_id=role_id,
            permission_codes=permission_codes,
            ip_address=request.remote_addr,
        )
        flash("Role permissions updated.", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("rbac.index"))
