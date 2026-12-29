from fastapi import APIRouter, HTTPException, Depends, Query, status
from typing import Optional, List
from backend.database import get_db
from backend.auth import require_roles

router = APIRouter(prefix="/api/audit-logs", tags=["Audit Logging"])

@router.get("/")
def get_audit_logs(
    actor: Optional[str] = None,
    action: Optional[str] = None,
    status_filter: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    current_user: dict = Depends(require_roles(["Administrator", "Team Lead / Supervisor"]))
):
    """
    Returns filterable, immutable audit logs.
    Restricted to Administrator and Team Lead / Supervisor roles.
    """
    with get_db() as conn:
        cur = conn.cursor()
        query = """
            SELECT 
                id, actor_user_id, actor_name, action, target_type, target_id, 
                status, timestamp, details, ip_address
            FROM audit_logs
            WHERE 1=1
        """
        params = []

        if actor and isinstance(actor, str):
            query += " AND (LOWER(actor_name) LIKE ? OR actor_user_id = ?)"
            params.extend([f"%{actor.lower()}%", actor if actor.isdigit() else -1])

        if action and isinstance(action, str):
            query += " AND LOWER(action) LIKE ?"
            params.append(f"%{action.lower()}%")

        if status_filter and isinstance(status_filter, str):
            query += " AND status = ?"
            params.append(status_filter.upper())

        if date_from and isinstance(date_from, str):
            query += " AND timestamp >= ?"
            params.append(date_from)

        if date_to and isinstance(date_to, str):
            query += " AND timestamp <= ?"
            params.append(date_to)

        # Count total matching
        count_query = f"SELECT COUNT(*) FROM ({query})"
        cur.execute(count_query, params)
        total_count = cur.fetchone()[0]

        safe_limit = limit if isinstance(limit, int) else 100
        safe_offset = offset if isinstance(offset, int) else 0

        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([safe_limit, safe_offset])

        cur.execute(query, params)
        logs = [dict(row) for row in cur.fetchall()]

        # Collect distinct action types for filter dropdown
        cur.execute("SELECT DISTINCT action FROM audit_logs ORDER BY action ASC")
        action_types = [r["action"] for r in cur.fetchall()]

        return {
            "total": total_count,
            "limit": safe_limit,
            "offset": safe_offset,
            "action_types": action_types,
            "logs": logs
        }
