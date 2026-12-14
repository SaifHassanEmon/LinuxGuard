"""Sandboxed file and directory permission management routes."""

from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.database import get_db
from app.decorators import permission_required
from app.services.group_service import list_managed_groups
from app.services.permission_service import (
    PermissionManagementError,
    change_file_mode,
    change_file_owner,
    create_sandbox_item,
    list_sandbox_entries,
)
from app.services.safety_guard import SafetyViolationError
from app.services.user_service import list_managed_users

permissions_bp = Blueprint("permissions", __name__)


@permissions_bp.route("/permissions", methods=["GET"])
@permission_required("permissions.read")
def index():
    conn = get_db()
    current_dir = request.args.get("dir", "").strip()
    entries = []
    try:
        entries = list_sandbox_entries(current_dir)
    except (SafetyViolationError, PermissionManagementError, FileNotFoundError) as exc:
        flash(str(exc), "error")
        current_dir = ""
        entries = list_sandbox_entries("")

    return render_template(
        "permissions.html",
        current_dir=current_dir,
        entries=entries,
        users=list_managed_users(conn),
        groups=list_managed_groups(conn),
    )


@permissions_bp.route("/permissions/create", methods=["POST"])
@permission_required("permissions.manage")
def create_item():
    conn = get_db()
    relative_path = request.form.get("relative_path", "").strip()
    is_dir = request.form.get("item_type", "file") == "dir"
    content = request.form.get("content", "")
    try:
        entry = create_sandbox_item(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            relative_path=relative_path,
            is_dir=is_dir,
            content=content,
            ip_address=request.remote_addr,
        )
        flash(f"Created sandbox item '{entry['relative_path']}'.", "success")
    except (SafetyViolationError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("permissions.index"))


@permissions_bp.route("/permissions/chmod", methods=["POST"])
@permission_required("permissions.manage")
def chmod_item():
    conn = get_db()
    relative_path = request.form.get("relative_path", "").strip()
    mode = request.form.get("mode", "").strip()
    current_dir = request.form.get("current_dir", "").strip()
    try:
        updated = change_file_mode(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            relative_path=relative_path,
            mode=mode,
            ip_address=request.remote_addr,
        )
        flash(
            f"Updated mode for '{updated['relative_path']}' to {updated['octal_mode']} ({updated['symbolic_mode']}).",
            "success",
        )
    except (SafetyViolationError, PermissionManagementError, FileNotFoundError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("permissions.index", dir=current_dir))


@permissions_bp.route("/permissions/chown", methods=["POST"])
@permission_required("permissions.manage")
def chown_item():
    conn = get_db()
    relative_path = request.form.get("relative_path", "").strip()
    owner = request.form.get("owner", "").strip() or None
    group = request.form.get("group", "").strip() or None
    current_dir = request.form.get("current_dir", "").strip()
    try:
        updated = change_file_owner(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            relative_path=relative_path,
            owner=owner,
            group=group,
            ip_address=request.remote_addr,
        )
        flash(
            f"Updated ownership for '{updated['relative_path']}' to {updated['owner']}:{updated['group']}.",
            "success",
        )
    except (SafetyViolationError, PermissionManagementError, ValueError, FileNotFoundError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("permissions.index", dir=current_dir))
