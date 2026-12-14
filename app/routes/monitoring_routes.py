"""Login activity monitoring and audit log viewer/export routes."""

from __future__ import annotations

import csv
import io

from flask import Blueprint, Response, flash, redirect, render_template, request, url_for

from app.database import get_db
from app.decorators import permission_required
from app.services.audit_service import list_audit_logs
from app.services.monitoring_service import (
    list_login_activities,
    read_active_who_sessions,
    sync_wsl_login_events,
)

monitoring_bp = Blueprint("monitoring", __name__)


@monitoring_bp.route("/monitoring/logins", methods=["GET"])
@permission_required("monitoring.read")
def login_activity():
    conn = get_db()
    source_type = request.args.get("source_type", "").strip() or None
    event_type = request.args.get("event_type", "").strip() or None
    username = request.args.get("username", "").strip() or None

    activities = list_login_activities(
        conn,
        source_type=source_type,
        event_type=event_type,
        username=username,
        limit=150,
    )
    active_sessions = read_active_who_sessions()
    return render_template(
        "login_activity.html",
        activities=activities,
        active_sessions=active_sessions,
        filters={
            "source_type": source_type or "",
            "event_type": event_type or "",
            "username": username or "",
        },
    )


@monitoring_bp.route("/monitoring/logins/sync", methods=["POST"])
@permission_required("monitoring.read")
def sync_wsl_logins():
    conn = get_db()
    inserted = sync_wsl_login_events(conn, limit=50)
    flash(f"Synchronized {inserted} new Ubuntu WSL login/session record(s).", "success")
    return redirect(url_for("monitoring.login_activity"))


@monitoring_bp.route("/monitoring/audits", methods=["GET"])
@permission_required("audit.read")
def audit_logs():
    conn = get_db()
    status = request.args.get("status", "").strip() or None
    target_type = request.args.get("target_type", "").strip() or None
    actor_username = request.args.get("actor", "").strip() or None
    search = request.args.get("q", "").strip() or None

    logs = list_audit_logs(
        conn,
        status=status,
        target_type=target_type,
        actor_username=actor_username,
        search=search,
        limit=200,
    )
    return render_template(
        "audit_logs.html",
        logs=logs,
        filters={
            "status": status or "",
            "target_type": target_type or "",
            "actor": actor_username or "",
            "q": search or "",
        },
    )


@monitoring_bp.route("/monitoring/audits/export", methods=["GET"])
@permission_required("audit.read")
def export_audits_csv():
    conn = get_db()
    logs = list_audit_logs(conn, limit=500)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "created_at",
            "actor_username",
            "action",
            "target_type",
            "target_identifier",
            "status",
            "command_executed",
            "details",
            "ip_address",
        ]
    )
    for row in logs:
        writer.writerow(
            [
                row["id"],
                row["created_at"],
                row["actor_username"],
                row["action"],
                row["target_type"],
                row["target_identifier"],
                row["status"],
                row["command_executed"] or "",
                row["details"] or "",
                row["ip_address"] or "",
            ]
        )

    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=uapms_audit_logs.csv"},
    )
