"""Web console authentication routes."""

from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from app.database import get_db
from app.decorators import login_required
from app.services.auth_service import (
    AuthenticationError,
    authenticate_user,
    change_app_user_password,
    record_logout,
)
from app.services.password_service import PolicyValidationError, enforce_password_complexity

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("current_user"):
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        try:
            user = authenticate_user(
                conn,
                username,
                password,
                ip_address=request.remote_addr,
                user_agent=request.headers.get("User-Agent"),
            )
            session.clear()
            session["user_id"] = user["id"]
            if user.get("must_change_password"):
                flash("Please update your temporary password.", "warning")
            else:
                flash(f"Signed in as {user['username']} ({user['role_name']}).", "success")
            next_url = request.args.get("next") or url_for("dashboard.index")
            if not next_url.startswith("/"):
                next_url = url_for("dashboard.index")
            return redirect(next_url)
        except AuthenticationError as exc:
            flash(str(exc), "error")

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    conn = get_db()
    record_logout(
        conn,
        user_id=g.current_user["id"],
        username=g.current_user["username"],
        ip_address=request.remote_addr,
        user_agent=request.headers.get("User-Agent"),
    )
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/account/password", methods=["POST"])
@login_required
def update_password():
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm_pw = request.form.get("confirm_password", "")

    if new_pw != confirm_pw:
        flash("New passwords do not match.", "error")
        return redirect(url_for("dashboard.index"))

    conn = get_db()
    try:
        enforce_password_complexity(conn, new_pw)
        change_app_user_password(
            conn,
            user_id=g.current_user["id"],
            current_password=current_pw,
            new_password=new_pw,
            ip_address=request.remote_addr,
        )
        flash("Application password updated successfully.", "success")
    except (AuthenticationError, PolicyValidationError) as exc:
        flash(str(exc), "error")

    return redirect(url_for("dashboard.index"))
