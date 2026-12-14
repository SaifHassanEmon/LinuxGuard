"""Linux test group management and membership routes."""

from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.database import get_db
from app.decorators import permission_required
from app.services.group_service import (
    GroupManagementError,
    add_user_to_group,
    create_linux_group,
    delete_linux_group,
    list_managed_groups,
    remove_user_from_group,
)
from app.services.safety_guard import SafetyViolationError
from app.services.user_service import list_managed_users

groups_bp = Blueprint("groups", __name__)


@groups_bp.route("/groups", methods=["GET"])
@permission_required("groups.read")
def index():
    conn = get_db()
    return render_template(
        "groups.html",
        groups=list_managed_groups(conn),
        users=list_managed_users(conn),
    )


@groups_bp.route("/groups/create", methods=["POST"])
@permission_required("groups.manage")
def create_group():
    conn = get_db()
    group_name = request.form.get("group_name", "")
    description = request.form.get("description", "")
    try:
        create_linux_group(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            group_name=group_name,
            description=description,
            ip_address=request.remote_addr,
        )
        flash(f"Linux test group '{group_name}' created.", "success")
    except (SafetyViolationError, GroupManagementError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("groups.index"))


@groups_bp.route("/groups/<group_name>/delete", methods=["POST"])
@permission_required("groups.manage")
def remove_group(group_name: str):
    conn = get_db()
    try:
        delete_linux_group(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            group_name=group_name,
            ip_address=request.remote_addr,
        )
        flash(f"Linux test group '{group_name}' deleted.", "success")
    except (SafetyViolationError, GroupManagementError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("groups.index"))


@groups_bp.route("/groups/membership", methods=["POST"])
@permission_required("groups.manage")
def update_membership():
    conn = get_db()
    username = request.form.get("username", "")
    group_name = request.form.get("group_name", "")
    action = request.form.get("action", "add")

    try:
        if action == "remove":
            remove_user_from_group(
                conn,
                actor_id=g.current_user["id"],
                actor_username=g.current_user["username"],
                username=username,
                group_name=group_name,
                ip_address=request.remote_addr,
            )
            flash(f"Removed '{username}' from '{group_name}'.", "success")
        else:
            add_user_to_group(
                conn,
                actor_id=g.current_user["id"],
                actor_username=g.current_user["username"],
                username=username,
                group_name=group_name,
                ip_address=request.remote_addr,
            )
            flash(f"Added '{username}' to '{group_name}'.", "success")
    except (SafetyViolationError, GroupManagementError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("groups.index"))
