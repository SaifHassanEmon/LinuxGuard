"""Linux test user management and bulk CSV creation routes."""

from __future__ import annotations

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from app.database import get_db
from app.decorators import permission_required
from app.services.group_service import list_managed_groups
from app.services.password_service import PolicyValidationError, get_active_policy
from app.services.safety_guard import SafetyViolationError
from app.services.user_service import (
    UserManagementError,
    bulk_create_users_from_csv,
    create_linux_user,
    delete_linux_user,
    list_managed_users,
    set_linux_user_lock,
)

users_bp = Blueprint("users", __name__)


@users_bp.route("/users", methods=["GET"])
@permission_required("users.read")
def index():
    conn = get_db()
    return render_template(
        "users.html",
        users=list_managed_users(conn),
        groups=list_managed_groups(conn),
        shells=current_app.config["ALLOWED_SHELLS"],
        active_policy=get_active_policy(conn),
    )


@users_bp.route("/users/create", methods=["POST"])
@permission_required("users.create")
def create_user():
    conn = get_db()
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    shell = request.form.get("shell", "/bin/bash")
    primary_group = request.form.get("primary_group", "").strip() or None

    try:
        create_linux_user(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            username=username,
            password=password,
            shell=shell,
            primary_group=primary_group,
            ip_address=request.remote_addr,
        )
        flash(f"Linux test user '{username}' created successfully.", "success")
    except (SafetyViolationError, PolicyValidationError, UserManagementError, ValueError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("users.index"))


@users_bp.route("/users/<username>/toggle-lock", methods=["POST"])
@permission_required("users.manage")
def toggle_lock(username: str):
    conn = get_db()
    action = request.form.get("action", "lock")
    locked = action == "lock"
    try:
        set_linux_user_lock(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            username=username,
            locked=locked,
            ip_address=request.remote_addr,
        )
        flash(
            f"Linux test user '{username}' {'locked' if locked else 'unlocked'}.",
            "success",
        )
    except (SafetyViolationError, UserManagementError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("users.index"))


@users_bp.route("/users/<username>/delete", methods=["POST"])
@permission_required("users.manage")
def remove_user(username: str):
    conn = get_db()
    remove_home = request.form.get("remove_home", "1") == "1"
    try:
        delete_linux_user(
            conn,
            actor_id=g.current_user["id"],
            actor_username=g.current_user["username"],
            username=username,
            remove_home=remove_home,
            ip_address=request.remote_addr,
        )
        flash(f"Linux test user '{username}' deleted.", "success")
    except (SafetyViolationError, UserManagementError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("users.index"))


@users_bp.route("/users/bulk", methods=["GET", "POST"])
@permission_required("users.bulk_create")
def bulk_create():
    conn = get_db()
    batch_report = None

    if request.method == "POST":
        uploaded = request.files.get("csv_file")
        csv_text = request.form.get("csv_text", "").strip()
        filename = "inline_input.csv"

        if uploaded and uploaded.filename:
            filename = uploaded.filename
            csv_text = uploaded.read().decode("utf-8", errors="replace")

        if not csv_text:
            flash("Please upload a CSV file or paste CSV rows.", "error")
        else:
            try:
                batch_report = bulk_create_users_from_csv(
                    conn,
                    actor_id=g.current_user["id"],
                    actor_username=g.current_user["username"],
                    filename=filename,
                    csv_text=csv_text,
                    ip_address=request.remote_addr,
                )
                flash(
                    f"Bulk batch #{batch_report['batch_id']} finished: "
                    f"{batch_report['success_count']} succeeded, {batch_report['failed_count']} failed.",
                    "success" if batch_report["failed_count"] == 0 else "warning",
                )
            except ValueError as exc:
                flash(str(exc), "error")

    batches = [
        dict(row)
        for row in conn.execute(
            """
            SELECT b.*, u.username AS uploaded_by_username
            FROM bulk_user_batches b
            LEFT JOIN app_users u ON u.id = b.uploaded_by
            ORDER BY b.id DESC
            LIMIT 15
            """
        ).fetchall()
    ]
    return render_template(
        "bulk_users.html",
        batch_report=batch_report,
        batches=batches,
        active_policy=get_active_policy(conn),
    )
