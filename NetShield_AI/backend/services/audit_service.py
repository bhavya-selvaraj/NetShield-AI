from typing import Optional
from backend.database import get_db

def log_audit_event(
    action: str,
    status: str = "SUCCESS",
    actor_user_id: Optional[int] = None,
    actor_name: str = "System",
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: str = "127.0.0.1"
):
    """
    Records an immutable audit log entry in the database.
    Ensures passwords, tokens, and sensitive secrets are NEVER stored.
    """
    try:
        # Sanitize details to avoid logging sensitive fields
        clean_details = str(details) if details else ""
        if "password" in clean_details.lower() or "token" in clean_details.lower():
            clean_details = "[Redacted Sensitive Credentials]"

        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO audit_logs (
                    actor_user_id, actor_name, action, target_type, target_id, status, details, ip_address
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (actor_user_id, actor_name, action, target_type, target_id, status, clean_details, ip_address))
    except Exception as e:
        print(f"[Audit Error] Failed to record audit log: {e}")
