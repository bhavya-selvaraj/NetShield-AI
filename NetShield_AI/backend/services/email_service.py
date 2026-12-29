from email.message import EmailMessage
import html
import os
import smtplib
from typing import List, Optional


def _parse_email_list(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    items = []
    seen = set()
    for part in str(raw).replace(";", ",").split(","):
        addr = part.strip()
        if addr and "@" in addr and addr.lower() not in seen:
            seen.add(addr.lower())
            items.append(addr)
    return items


def _ensure_settings_row(conn):
    cur = conn.cursor()
    cur.execute("SELECT * FROM email_alert_settings WHERE id = 1")
    row = cur.fetchone()
    if row:
        return dict(row)

    smtp_host = os.environ.get("SMTP_HOST", "")
    smtp_port = int(os.environ.get("SMTP_PORT", "587") or 587)
    smtp_user = os.environ.get("SMTP_USER", "")
    smtp_password = os.environ.get("SMTP_PASSWORD", "")
    from_email = os.environ.get("SMTP_FROM", smtp_user)
    use_tls = 1 if os.environ.get("SMTP_USE_TLS", "true").lower() in ("1", "true", "yes") else 0
    recipient_emails = os.environ.get("ALERT_EMAIL_RECIPIENTS", "")

    cur.execute("""
        INSERT INTO email_alert_settings (
            id, enabled, smtp_host, smtp_port, smtp_user, smtp_password,
            from_email, use_tls, recipient_emails, notify_assigned_analyst, notify_admins_on_high
        ) VALUES (1, 1, ?, ?, ?, ?, ?, ?, ?, 1, 1)
    """, (smtp_host, smtp_port, smtp_user, smtp_password, from_email, use_tls, recipient_emails))
    cur.execute("SELECT * FROM email_alert_settings WHERE id = 1")
    return dict(cur.fetchone())


def get_email_settings(conn, mask_secret: bool = True) -> dict:
    settings = _ensure_settings_row(conn)
    # Environment fallback if DB fields are blank
    if not settings.get("smtp_host") and os.environ.get("SMTP_HOST"):
        settings["smtp_host"] = os.environ.get("SMTP_HOST", "")
    if not settings.get("smtp_user") and os.environ.get("SMTP_USER"):
        settings["smtp_user"] = os.environ.get("SMTP_USER", "")
    if not settings.get("smtp_password") and os.environ.get("SMTP_PASSWORD"):
        settings["smtp_password"] = os.environ.get("SMTP_PASSWORD", "")
    if not settings.get("from_email"):
        settings["from_email"] = os.environ.get("SMTP_FROM", "") or settings.get("smtp_user", "")
    if not settings.get("recipient_emails") and os.environ.get("ALERT_EMAIL_RECIPIENTS"):
        settings["recipient_emails"] = os.environ.get("ALERT_EMAIL_RECIPIENTS", "")

    has_password = bool(settings.get("smtp_password"))
    smtp_configured = bool(settings.get("smtp_host") and settings.get("smtp_user") and has_password)

    result = {
        "enabled": bool(settings.get("enabled", 1)),
        "smtp_host": settings.get("smtp_host") or "",
        "smtp_port": int(settings.get("smtp_port") or 587),
        "smtp_user": settings.get("smtp_user") or "",
        "from_email": settings.get("from_email") or "",
        "use_tls": bool(settings.get("use_tls", 1)),
        "recipient_emails": settings.get("recipient_emails") or "",
        "notify_assigned_analyst": bool(settings.get("notify_assigned_analyst", 1)),
        "notify_admins_on_high": bool(settings.get("notify_admins_on_high", 1)),
        "has_password": has_password,
        "smtp_configured": smtp_configured,
        "updated_at": str(settings.get("updated_at") or ""),
    }
    if not mask_secret:
        result["smtp_password"] = settings.get("smtp_password") or ""
    return result


def save_email_settings(conn, payload) -> dict:
    current = _ensure_settings_row(conn)
    new_pwd = payload.smtp_password if payload.smtp_password else current.get("smtp_password", "")
    from_addr = (payload.from_email or "").strip() or (payload.smtp_user or "").strip()

    cur = conn.cursor()
    cur.execute("""
        UPDATE email_alert_settings
        SET enabled = ?, smtp_host = ?, smtp_port = ?, smtp_user = ?, smtp_password = ?,
            from_email = ?, use_tls = ?, recipient_emails = ?,
            notify_assigned_analyst = ?, notify_admins_on_high = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = 1
    """, (
        1 if payload.enabled else 0,
        (payload.smtp_host or "").strip(),
        int(payload.smtp_port),
        (payload.smtp_user or "").strip(),
        new_pwd,
        from_addr,
        1 if payload.use_tls else 0,
        (payload.recipient_emails or "").strip(),
        1 if payload.notify_assigned_analyst else 0,
        1 if payload.notify_admins_on_high else 0,
    ))
    return get_email_settings(conn, mask_secret=True)


def resolve_alert_recipients(
    conn,
    alert_dict: dict,
    settings: dict,
    explicit_recipients: Optional[str] = None,
) -> List[str]:
    if explicit_recipients:
        explicit = _parse_email_list(explicit_recipients)
        if explicit:
            return explicit

    recipients = _parse_email_list(settings.get("recipient_emails"))
    seen = {r.lower() for r in recipients}
    cur = conn.cursor()

    def _add(email_addr: Optional[str]):
        if email_addr and "@" in email_addr and email_addr.lower() not in seen:
            seen.add(email_addr.lower())
            recipients.append(email_addr.strip())

    # 1. Assigned analyst email
    assigned = alert_dict.get("assigned_to")
    if settings.get("notify_assigned_analyst") and assigned and assigned != "Unassigned":
        cur.execute("SELECT email FROM users WHERE username = ? AND status = 'active'", (assigned,))
        row = cur.fetchone()
        if row:
            _add(row["email"])

    # 2. Administrators and Team Leads on Critical / High severity alerts
    if settings.get("notify_admins_on_high") and alert_dict.get("severity") in ("Critical", "High"):
        cur.execute("""
            SELECT u.email
            FROM users u
            JOIN user_roles ur ON ur.user_id = u.id
            JOIN roles r ON r.id = ur.role_id
            WHERE u.status = 'active' AND r.role_name IN ('Administrator', 'Team Lead / Supervisor')
        """)
        for row in cur.fetchall():
            _add(row["email"])

    # 3. Fallback to active analysts/admins if still empty
    if not recipients:
        cur.execute("SELECT email FROM users WHERE status = 'active' ORDER BY id ASC LIMIT 3")
        for row in cur.fetchall():
            _add(row["email"])

    return recipients


def _deliver_smtp(settings: dict, recipients: List[str], subject: str, text_body: str, html_body: str) -> Optional[str]:
    """
    Attempt real SMTP delivery. Returns None on success, or error string on failure.
    """
    msg = EmailMessage()
    sender = settings.get("from_email") or settings.get("smtp_user") or "netshield-soc@local"
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    host = settings["smtp_host"]
    port = int(settings["smtp_port"])
    user = settings["smtp_user"]
    password = settings["smtp_password"]
    use_tls = settings.get("use_tls", True)

    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=8) as server:
                server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=8) as server:
                server.ehlo()
                if use_tls:
                    server.starttls()
                    server.ehlo()
                server.login(user, password)
                server.send_message(msg)
        return None
    except Exception as exc:
        return str(exc)


def _log_dispatch(conn, alert_id: Optional[int], recipients: List[str], subject: str, preview: str, status_str: str, error_msg: Optional[str]):
    cur = conn.cursor()
    for addr in recipients:
        cur.execute("""
            INSERT INTO email_dispatch_logs (alert_id, recipient_email, subject, body_preview, delivery_status, error_message)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (alert_id, addr, subject, preview[:500], status_str, error_msg))


def send_alert_email(
    conn,
    alert_dict: dict,
    explicit_recipients: Optional[str] = None,
    event_label: str = "Threat Alert",
    force: bool = False,
) -> dict:
    """
    Dispatches an email notification for a threat alert (real SMTP if configured,
    or queued outbox log entry if SMTP credentials have not been set yet).
    """
    settings = get_email_settings(conn, mask_secret=False)
    if not settings["enabled"] and not force:
        return {"dispatched": False, "status": "DISABLED", "recipients": []}

    recipients = resolve_alert_recipients(conn, alert_dict, settings, explicit_recipients)
    if not recipients:
        return {"dispatched": False, "status": "NO_RECIPIENTS", "recipients": []}

    alert_id = alert_dict.get("id")
    severity = alert_dict.get("severity", "Medium")
    alert_type = alert_dict.get("alert_type", "Security Incident")
    tier = alert_dict.get("priority_tier") or f"Score {alert_dict.get('priority_score', 50)}"
    src = alert_dict.get("source_ip", "Unknown")
    dst = alert_dict.get("destination_ip", "Unknown")
    action = alert_dict.get("action", "Flagged")
    status_val = alert_dict.get("status", "Open")
    ts = alert_dict.get("timestamp", "")
    desc = alert_dict.get("description") or "No additional details."
    assigned = alert_dict.get("assigned_to") or "Unassigned"

    subject = f"[NetShield AI SOC] [{severity.upper()}] {event_label}: {alert_type} ({src} -> {dst})"
    text_body = (
        f"NetShield AI Security Operations Center - {event_label}\n"
        f"========================================================\n"
        f"Alert ID:       #{alert_id}\n"
        f"Threat Type:    {alert_type}\n"
        f"Severity:       {severity}\n"
        f"Priority:       {tier}\n"
        f"Source IP:      {src}\n"
        f"Destination IP: {dst}\n"
        f"Action Taken:   {action}\n"
        f"Incident State: {status_val}\n"
        f"Assigned To:    {assigned}\n"
        f"Timestamp:      {ts}\n"
        f"Description:    {desc}\n"
    )
    html_body = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;background:#0b0f19;color:#f8fafc;padding:20px;border-radius:10px;">
      <h2 style="margin:0 0 8px 0;color:#a5b4fc;">NetShield AI SOC — {html.escape(str(event_label))}</h2>
      <p style="margin:0 0 14px 0;color:#94a3b8;">Severity: <strong style="color:#f87171;">{html.escape(str(severity))}</strong> | Priority: <strong>{html.escape(str(tier))}</strong></p>
      <table style="border-collapse:collapse;width:100%;font-size:13px;background:#13192b;border:1px solid #1e293b;">
        <tr><td style="padding:8px;color:#94a3b8;">Alert ID</td><td style="padding:8px;">#{html.escape(str(alert_id))}</td></tr>
        <tr><td style="padding:8px;color:#94a3b8;">Threat Type</td><td style="padding:8px;"><strong>{html.escape(str(alert_type))}</strong></td></tr>
        <tr><td style="padding:8px;color:#94a3b8;">Source → Destination</td><td style="padding:8px;"><code>{html.escape(str(src))}</code> → <code>{html.escape(str(dst))}</code></td></tr>
        <tr><td style="padding:8px;color:#94a3b8;">Action / Status</td><td style="padding:8px;">{html.escape(str(action))} / {html.escape(str(status_val))}</td></tr>
        <tr><td style="padding:8px;color:#94a3b8;">Assigned To</td><td style="padding:8px;">{html.escape(str(assigned))}</td></tr>
        <tr><td style="padding:8px;color:#94a3b8;">Timestamp</td><td style="padding:8px;">{html.escape(str(ts))}</td></tr>
        <tr><td style="padding:8px;color:#94a3b8;">Details</td><td style="padding:8px;">{html.escape(str(desc))}</td></tr>
      </table>
    </div>
    """

    if settings["smtp_configured"]:
        err = _deliver_smtp(settings, recipients, subject, text_body, html_body)
        if err is None:
            _log_dispatch(conn, alert_id, recipients, subject, text_body, "SENT", None)
            return {"dispatched": True, "status": "SENT", "recipients": recipients, "subject": subject}
        _log_dispatch(conn, alert_id, recipients, subject, text_body, "FAILED", err)
        return {"dispatched": False, "status": "FAILED", "recipients": recipients, "error": err, "subject": subject}

    _log_dispatch(
        conn,
        alert_id,
        recipients,
        subject,
        text_body,
        "QUEUED (SMTP Not Configured)",
        "Configure SMTP_HOST, SMTP_USER, and SMTP_PASSWORD in Email Settings to deliver via mail server.",
    )
    return {
        "dispatched": False,
        "status": "QUEUED (SMTP Not Configured)",
        "recipients": recipients,
        "subject": subject,
    }


def send_test_email(conn, explicit_recipients: Optional[str] = None) -> dict:
    sample_alert = {
        "id": 0,
        "alert_type": "Test Security Notification",
        "severity": "High",
        "priority_tier": "P2 - High",
        "priority_score": 72,
        "source_ip": "192.168.1.105",
        "destination_ip": "10.0.0.4",
        "action": "Flagged",
        "status": "Open",
        "assigned_to": "Unassigned",
        "timestamp": "Live Test",
        "description": "Verification test from NetShield AI Alert Management Email Engine.",
    }
    return send_alert_email(
        conn,
        sample_alert,
        explicit_recipients=explicit_recipients,
        event_label="SMTP Test Alert",
        force=True,
    )


def send_custom_security_email(
    conn,
    subject: str,
    text_body: str,
    html_body: str,
    explicit_recipients: Optional[str] = None,
    severity: str = "High",
    alert_id: Optional[int] = None,
    force: bool = True,
) -> dict:
    """
    Sends a custom security notification or analytics Threat Intelligence Report
    using the configured SMTP settings and logs delivery in email_dispatch_logs.
    """
    settings = get_email_settings(conn, mask_secret=False)
    if not settings["enabled"] and not force:
        return {"dispatched": False, "status": "DISABLED", "recipients": []}

    recipients = resolve_alert_recipients(
        conn,
        {"severity": severity, "assigned_to": None},
        settings,
        explicit_recipients=explicit_recipients,
    )
    if not recipients:
        return {"dispatched": False, "status": "NO_RECIPIENTS", "recipients": []}

    if settings["smtp_configured"]:
        err = _deliver_smtp(settings, recipients, subject, text_body, html_body)
        if err is None:
            _log_dispatch(conn, alert_id, recipients, subject, text_body, "SENT", None)
            return {"dispatched": True, "status": "SENT", "recipients": recipients, "subject": subject}
        _log_dispatch(conn, alert_id, recipients, subject, text_body, "FAILED", err)
        return {"dispatched": False, "status": "FAILED", "recipients": recipients, "error": err, "subject": subject}

    _log_dispatch(
        conn,
        alert_id,
        recipients,
        subject,
        text_body,
        "QUEUED (SMTP Not Configured)",
        "Configure SMTP_HOST, SMTP_USER, and SMTP_PASSWORD in Email Settings to deliver via mail server.",
    )
    return {
        "dispatched": False,
        "status": "QUEUED (SMTP Not Configured)",
        "recipients": recipients,
        "subject": subject,
    }
