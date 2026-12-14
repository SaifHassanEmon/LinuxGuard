"""Overview dashboard route."""

from __future__ import annotations

from flask import Blueprint, render_template

from app.database import get_db
from app.decorators import permission_required
from app.services.audit_service import list_audit_logs
from app.services.monitoring_service import list_login_activities, read_active_who_sessions
from app.services.password_service import get_active_policy

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@permission_required("dashboard.view")
def index():
    conn = get_db()
    user_counts = conn.execute(
        """
        SELECT
            SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_users,
            SUM(CASE WHEN status = 'locked' THEN 1 ELSE 0 END) AS locked_users
        FROM linux_users
        """
    ).fetchone()
    group_count = conn.execute(
        "SELECT COUNT(*) AS cnt FROM linux_groups WHERE status = 'active'"
    ).fetchone()["cnt"]
    app_user_count = conn.execute(
        "SELECT COUNT(*) AS cnt FROM app_users WHERE is_active = 1"
    ).fetchone()["cnt"]
    audit_count = conn.execute("SELECT COUNT(*) AS cnt FROM audit_logs").fetchone()["cnt"]

    stats = {
        "active_linux_users": user_counts["active_users"] or 0,
        "locked_linux_users": user_counts["locked_users"] or 0,
        "active_groups": group_count,
        "app_users": app_user_count,
        "total_audits": audit_count,
        "live_wsl_sessions": len(read_active_who_sessions()),
        "active_policy": get_active_policy(conn),
    }

    recent_audits = list_audit_logs(conn, limit=8)
    recent_logins = list_login_activities(conn, limit=8)
    return render_template(
        "dashboard.html",
        stats=stats,
        recent_audits=recent_audits,
        recent_logins=recent_logins,
    )
