from datetime import datetime
import random
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.auth import get_current_user
from backend.database import get_db
from backend.models import (
    AlertCreate,
    AlertIncidentUpdate,
    EmailSettingsUpdate,
    SendAlertEmailRequest,
)
from backend.services.audit_service import log_audit_event
from backend.services.email_service import (
    get_email_settings,
    save_email_settings,
    send_alert_email,
    send_custom_security_email,
    send_test_email,
)

router = APIRouter(prefix="/api/alerts", tags=["Alert Management"])

SEVERITY_BASE = {
    "Critical": 85,
    "High": 68,
    "Medium": 45,
    "Low": 22,
}

HIGH_IMPACT_TYPES = {"ddos attack", "sql injection", "ransomware", "data exfiltration", "command & control"}
MEDIUM_IMPACT_TYPES = {"port scan", "brute force", "xss attack", "privilege escalation"}


def _compute_priority(
    severity: str,
    alert_type: str,
    action: str,
    status_val: str = "Open",
    packet_hits: int = 0,
):
    score = SEVERITY_BASE.get(severity, 45)
    atype = (alert_type or "").lower()
    if any(k in atype for k in HIGH_IMPACT_TYPES):
        score += 8
    elif any(k in atype for k in MEDIUM_IMPACT_TYPES):
        score += 4

    if action == "Flagged":
        score += 5
    elif action == "Blocked":
        score -= 3

    score += min(7, max(0, packet_hits // 5))
    score = max(1, min(100, score))

    if score >= 80:
        tier = "P1 - Critical"
    elif score >= 60:
        tier = "P2 - High"
    elif score >= 35:
        tier = "P3 - Medium"
    else:
        tier = "P4 - Low"

    return score, tier


def _ensure_bootstrap_notifications(conn):
    """Seed initial security notifications for existing alerts when table is empty."""
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM security_notifications")
    if cur.fetchone()[0] > 0:
        return

    cur.execute("""
        SELECT id, alert_type, source_ip, destination_ip, severity, status
        FROM alerts
        ORDER BY id ASC
        LIMIT 5
    """)
    for row in cur.fetchall():
        sev = row["severity"]
        if sev in ("Critical", "High", "Medium"):
            cur.execute("""
                INSERT INTO security_notifications (alert_id, title, message, severity, channel, is_read)
                VALUES (?, ?, ?, ?, 'SOC Dashboard', ?)
            """, (
                row["id"],
                f"{sev} Alert: {row['alert_type']}",
                f"Source {row['source_ip']} targeting {row['destination_ip']} (Status: {row['status']})",
                sev,
                1 if row["status"] == "Resolved" else 0,
            ))


def _create_notification(conn, alert_id: Optional[int], title: str, message: str, severity: str, channel: str = "Real-Time Engine"):
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO security_notifications (alert_id, title, message, severity, channel, is_read)
        VALUES (?, ?, ?, ?, ?, 0)
    """, (alert_id, title, message, severity, channel))


@router.get("/")
def list_alerts_and_incidents(
    severity: Optional[str] = Query(None),
    alert_status: Optional[str] = Query(None, alias="status"),
    search: Optional[str] = Query(None),
    sort_by: str = Query("priority", pattern="^(priority|recent)$"),
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
):
    """
    Alert Management Module:
    - Real-time threat alerts listing & filtering
    - Alert prioritization (P1-P4 tiering & 0-100 priority score)
    - Incident management metadata (assigned analyst, status, notes)
    - Security notifications summary
    """
    with get_db() as conn:
        _ensure_bootstrap_notifications(conn)
        cur = conn.cursor()

        # Correlate packet activity per source IP for dynamic prioritization
        cur.execute("""
            SELECT source_ip, COUNT(*) as hit_count
            FROM packets
            WHERE classification IN ('Suspicious', 'Malicious')
            GROUP BY source_ip
        """)
        src_hits = {r["source_ip"]: r["hit_count"] for r in cur.fetchall()}

        cur.execute("""
            SELECT id, timestamp, alert_type, source_ip, destination_ip, severity,
                   action, status, description, priority_score, assigned_to,
                   incident_notes, updated_at
            FROM alerts
        """)
        all_rows = [dict(r) for r in cur.fetchall()]

        enriched = []
        for row in all_rows:
            hits = src_hits.get(row["source_ip"], 0)
            score, tier = _compute_priority(
                row["severity"],
                row["alert_type"],
                row["action"],
                row["status"] or "Open",
                hits,
            )
            row["priority_score"] = score
            row["priority_tier"] = tier
            row["correlated_packets"] = hits
            row["assigned_to"] = row.get("assigned_to") or "Unassigned"
            row["incident_notes"] = row.get("incident_notes") or ""

            # Persist recalculated priority score if needed
            cur.execute("UPDATE alerts SET priority_score = ? WHERE id = ?", (score, row["id"]))
            enriched.append(row)

        # Summary across all alerts
        open_count = sum(1 for a in enriched if a["status"] == "Open")
        investigating_count = sum(1 for a in enriched if a["status"] == "Investigating")
        resolved_count = sum(1 for a in enriched if a["status"] == "Resolved")
        dismissed_count = sum(1 for a in enriched if a["status"] == "Dismissed")
        critical_count = sum(1 for a in enriched if a["severity"] == "Critical")
        p1_count = sum(1 for a in enriched if a["priority_score"] >= 80 and a["status"] in ("Open", "Investigating"))
        priority_breakdown = {
            "P1": sum(1 for a in enriched if a["priority_score"] >= 80),
            "P2": sum(1 for a in enriched if 60 <= a["priority_score"] < 80),
            "P3": sum(1 for a in enriched if 35 <= a["priority_score"] < 60),
            "P4": sum(1 for a in enriched if a["priority_score"] < 35),
        }

        # Apply filters
        filtered = enriched
        if severity:
            filtered = [a for a in filtered if a["severity"].lower() == severity.strip().lower()]
        if alert_status:
            filtered = [a for a in filtered if (a["status"] or "").lower() == alert_status.strip().lower()]
        if search:
            q = search.strip().lower()
            filtered = [
                a for a in filtered
                if q in (a["alert_type"] or "").lower()
                or q in (a["source_ip"] or "").lower()
                or q in (a["destination_ip"] or "").lower()
                or q in (a["description"] or "").lower()
                or q in (a["assigned_to"] or "").lower()
            ]

        if sort_by == "priority":
            status_rank = {"Open": 0, "Investigating": 1, "Dismissed": 2, "Resolved": 3}
            filtered.sort(
                key=lambda a: (status_rank.get(a["status"], 9), -a["priority_score"], -a["id"])
            )
        else:
            filtered.sort(key=lambda a: (a["timestamp"], a["id"]), reverse=True)

        cur.execute("""
            SELECT id, alert_id, title, message, severity, channel, is_read, created_at
            FROM security_notifications
            ORDER BY is_read ASC, id DESC
            LIMIT 25
        """)
        notifications = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT COUNT(*) FROM security_notifications WHERE is_read = 0")
        unread_notifications = cur.fetchone()[0]

        cur.execute("""
            SELECT u.username, u.name, u.email, r.role_name as role
            FROM users u
            LEFT JOIN user_roles ur ON ur.user_id = u.id
            LEFT JOIN roles r ON r.id = ur.role_id
            WHERE u.status = 'active'
            ORDER BY u.name ASC
        """)
        analysts = [dict(r) for r in cur.fetchall()]

        email_cfg = get_email_settings(conn, mask_secret=True)
        cur.execute("""
            SELECT id, alert_id, recipient_email, subject, delivery_status, error_message, sent_at
            FROM email_dispatch_logs
            ORDER BY id DESC
            LIMIT 20
        """)
        email_logs = [dict(r) for r in cur.fetchall()]

        return {
            "summary": {
                "total_alerts": len(enriched),
                "open_count": open_count,
                "investigating_count": investigating_count,
                "resolved_count": resolved_count,
                "dismissed_count": dismissed_count,
                "critical_count": critical_count,
                "p1_count": p1_count,
                "priority_breakdown": priority_breakdown,
                "unread_notifications": unread_notifications,
                "email_enabled": email_cfg["enabled"],
                "smtp_configured": email_cfg["smtp_configured"],
            },
            "alerts": filtered[:limit],
            "notifications": notifications,
            "analysts": analysts,
            "email_logs": email_logs,
        }


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_alert(
    payload: AlertCreate,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Creates a new threat alert, prioritizes it, and emits a security notification."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    now_str = datetime.now().strftime("%b %d, %Y %H:%M:%S")
    score, tier = _compute_priority(payload.severity, payload.alert_type, payload.action, "Open", 0)

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO alerts (timestamp, alert_type, source_ip, destination_ip, severity, action, status, description, priority_score, assigned_to, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?, CURRENT_TIMESTAMP)
        """, (
            now_str,
            payload.alert_type.strip(),
            payload.source_ip.strip(),
            payload.destination_ip.strip(),
            payload.severity,
            payload.action,
            payload.description or f"Manual/API alert raised by {current_user['username']}",
            score,
            payload.assigned_to or None,
        ))
        alert_id = cur.lastrowid

        _create_notification(
            conn,
            alert_id,
            f"New {payload.severity} Threat Alert: {payload.alert_type}",
            f"{payload.source_ip} -> {payload.destination_ip} ({tier}, Action: {payload.action})",
            payload.severity,
            "Real-Time Alert Engine",
        )
        email_res = send_alert_email(
            conn,
            {
                "id": alert_id,
                "alert_type": payload.alert_type.strip(),
                "severity": payload.severity,
                "priority_tier": tier,
                "priority_score": score,
                "source_ip": payload.source_ip.strip(),
                "destination_ip": payload.destination_ip.strip(),
                "action": payload.action,
                "status": "Open",
                "assigned_to": payload.assigned_to or "Unassigned",
                "timestamp": now_str,
                "description": payload.description or f"Manual/API alert raised by {current_user['username']}",
            },
            event_label="New Threat Alert",
        )

    log_audit_event(
        action="ALERT_CREATE",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Alert",
        target_id=str(alert_id),
        details=f"Created {payload.severity} alert '{payload.alert_type}' ({tier}) from {payload.source_ip} (Email: {email_res['status']})",
        ip_address=client_ip,
    )

    return {
        "message": "Threat alert created and prioritized.",
        "alert_id": alert_id,
        "priority_score": score,
        "priority_tier": tier,
        "email_dispatch": email_res,
    }


@router.post("/sync-realtime")
def sync_realtime_alerts(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """
    Scans recent telemetry packets for high-risk Malicious/Suspicious flows
    and generates real-time prioritized threat alerts + security notifications
    when no open alert already covers that source/destination/threat pair.
    """
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    created_alerts = []

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT source_ip, destination_ip, destination_port, protocol,
                   COUNT(*) as hits,
                   SUM(CASE WHEN classification = 'Malicious' THEN 1 ELSE 0 END) as mal_hits,
                   MAX(packet_size) as max_size
            FROM packets
            WHERE classification IN ('Malicious', 'Suspicious')
            GROUP BY source_ip, destination_ip
            ORDER BY mal_hits DESC, hits DESC
            LIMIT 10
        """)
        candidates = [dict(r) for r in cur.fetchall()]

        now_str = datetime.now().strftime("%b %d, %Y %H:%M:%S")
        for cand in candidates:
            if len(created_alerts) >= 3:
                break

            src = cand["source_ip"]
            dst = cand["destination_ip"]
            port = int(cand["destination_port"] or 0)
            mal_hits = int(cand["mal_hits"] or 0)
            hits = int(cand["hits"] or 0)

            if mal_hits >= 5 or hits >= 12:
                severity = "Critical" if mal_hits >= 8 else "High"
            elif hits >= 3:
                severity = "Medium"
            else:
                continue

            if port in (21, 22, 23, 3389):
                alert_type = "Brute Force"
            elif hits >= 12:
                alert_type = "DDoS Attack"
            elif str(cand["protocol"]).upper() == "UNKNOWN":
                alert_type = "Protocol Anomaly"
            else:
                alert_type = "Intrusion Attempt"

            cur.execute("""
                SELECT id FROM alerts
                WHERE source_ip = ? AND destination_ip = ? AND status IN ('Open', 'Investigating')
                LIMIT 1
            """, (src, dst))
            if cur.fetchone():
                continue

            action = "Blocked" if severity == "Critical" else "Flagged"
            score, tier = _compute_priority(severity, alert_type, action, "Open", hits)
            desc = f"Real-time telemetry correlation: {hits} suspicious/malicious packets ({mal_hits} malicious) detected on port {port or 'N/A'}"

            cur.execute("""
                INSERT INTO alerts (timestamp, alert_type, source_ip, destination_ip, severity, action, status, description, priority_score, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?, CURRENT_TIMESTAMP)
            """, (now_str, alert_type, src, dst, severity, action, desc, score))
            alert_id = cur.lastrowid

            _create_notification(
                conn,
                alert_id,
                f"Real-Time {severity} Alert: {alert_type}",
                f"{src} -> {dst} ({hits} threat flows, {tier})",
                severity,
                "Telemetry Stream Monitor",
            )
            email_res = send_alert_email(
                conn,
                {
                    "id": alert_id,
                    "alert_type": alert_type,
                    "severity": severity,
                    "priority_tier": tier,
                    "priority_score": score,
                    "source_ip": src,
                    "destination_ip": dst,
                    "action": action,
                    "status": "Open",
                    "assigned_to": "Unassigned",
                    "timestamp": now_str,
                    "description": desc,
                },
                event_label="Real-Time Telemetry Alert",
            )
            created_alerts.append({
                "id": alert_id,
                "alert_type": alert_type,
                "source_ip": src,
                "destination_ip": dst,
                "severity": severity,
                "priority_score": score,
                "priority_tier": tier,
                "email_status": email_res["status"],
            })

    if created_alerts:
        log_audit_event(
            action="REALTIME_ALERT_SYNC",
            status="SUCCESS",
            actor_user_id=current_user["id"],
            actor_name=current_user["username"],
            target_type="Alert",
            target_id=",".join(str(a["id"]) for a in created_alerts),
            details=f"Generated {len(created_alerts)} real-time threat alert(s) from telemetry stream",
            ip_address=client_ip,
        )

    return {
        "generated_count": len(created_alerts),
        "generated_alerts": created_alerts,
        "message": (
            f"Detected and prioritized {len(created_alerts)} new real-time threat alert(s)."
            if created_alerts
            else "All active high-risk telemetry streams already have open incident alerts."
        ),
    }


@router.post("/simulate-realtime", status_code=status.HTTP_201_CREATED)
def simulate_realtime_threat_alert(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """
    Simulates an incoming live malicious flow in packets, generates a real-time
    prioritized threat alert, and emits an immediate security notification.
    """
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    scenarios = [
        ("DDoS Attack", "185.220.101.5", "10.0.0.4", 80, "TCP", 1480, "Critical", "Blocked", "High-rate SYN flood burst detected on perimeter gateway"),
        ("Brute Force", "45.33.32.156", "10.0.0.12", 22, "TCP", 512, "High", "Flagged", "Repeated SSH authentication failures detected in real time"),
        ("SQL Injection", "198.51.100.22", "10.0.0.8", 443, "HTTPS", 1320, "Critical", "Blocked", "Exploit payload signature detected in inbound HTTPS request"),
        ("Port Scan", "203.0.113.45", "192.168.1.1", 3389, "TCP", 256, "Medium", "Flagged", "Sequential reconnaissance probe across administrative ports"),
        ("Data Exfiltration", "192.168.1.110", "185.220.101.5", 4444, "UNKNOWN", 64000, "High", "Flagged", "Unusually large outbound transfer over unclassified port 4444"),
    ]
    alert_type, src, dst, dport, proto, size, severity, action, desc = random.choice(scenarios)
    pkt_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert_ts = datetime.now().strftime("%b %d, %Y %H:%M:%S")
    score, tier = _compute_priority(severity, alert_type, action, "Open", 10)

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO packets (timestamp, source_ip, destination_ip, source_port, destination_port, protocol, packet_size, direction, classification, info)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            pkt_ts,
            src,
            dst,
            random.randint(30000, 65000),
            dport,
            proto,
            size,
            "Outgoing" if src.startswith("192.168.") else "Incoming",
            "Malicious" if severity in ("Critical", "High") else "Suspicious",
            f"Real-time alert trigger: {alert_type} ({proto} {src} -> {dst}:{dport})",
        ))

        cur.execute("""
            INSERT INTO alerts (timestamp, alert_type, source_ip, destination_ip, severity, action, status, description, priority_score, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?, CURRENT_TIMESTAMP)
        """, (alert_ts, alert_type, src, dst, severity, action, desc, score))
        alert_id = cur.lastrowid

        _create_notification(
            conn,
            alert_id,
            f"Live {severity} Threat: {alert_type}",
            f"{src} -> {dst}:{dport} ({tier}) — {desc}",
            severity,
            "Real-Time Intrusion Sensor",
        )
        email_res = send_alert_email(
            conn,
            {
                "id": alert_id,
                "alert_type": alert_type,
                "severity": severity,
                "priority_tier": tier,
                "priority_score": score,
                "source_ip": src,
                "destination_ip": dst,
                "action": action,
                "status": "Open",
                "assigned_to": "Unassigned",
                "timestamp": alert_ts,
                "description": desc,
            },
            event_label="Live Threat Alert",
        )

    log_audit_event(
        action="REALTIME_THREAT_ALERT",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Alert",
        target_id=str(alert_id),
        details=f"Real-time {severity} alert #{alert_id} ({alert_type}, {tier}) triggered for {src} -> {dst} (Email: {email_res['status']})",
        ip_address=client_ip,
    )

    return {
        "message": f"Real-time {severity} alert raised: {alert_type} ({tier})",
        "email_dispatch": email_res,
        "alert": {
            "id": alert_id,
            "timestamp": alert_ts,
            "alert_type": alert_type,
            "source_ip": src,
            "destination_ip": dst,
            "severity": severity,
            "action": action,
            "status": "Open",
            "priority_score": score,
            "priority_tier": tier,
        },
    }


@router.get("/email-settings")
def read_email_settings(current_user: dict = Depends(get_current_user)):
    """Returns SMTP and recipient configuration for alert email delivery."""
    with get_db() as conn:
        return get_email_settings(conn, mask_secret=True)


@router.put("/email-settings")
def update_email_settings(
    payload: EmailSettingsUpdate,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Updates SMTP and alert email recipient settings."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    with get_db() as conn:
        updated = save_email_settings(conn, payload)
    log_audit_event(
        action="EMAIL_SETTINGS_UPDATE",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Settings",
        target_id="email_alert_settings",
        details=f"Updated alert email configuration (enabled={updated['enabled']}, smtp_configured={updated['smtp_configured']})",
        ip_address=client_ip,
    )
    return {"message": "Email alert settings saved.", "settings": updated}


@router.post("/email-settings/test")
def test_email_dispatch(
    payload: SendAlertEmailRequest,
    current_user: dict = Depends(get_current_user),
):
    """Sends a test security alert email using current SMTP settings."""
    with get_db() as conn:
        target = payload.recipient_emails or current_user.get("email")
        res = send_test_email(conn, explicit_recipients=target)
    return res


@router.get("/email-logs")
def get_email_dispatch_logs(
    limit: int = Query(30, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    """Returns recent email alert dispatch attempts and delivery statuses."""
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, alert_id, recipient_email, subject, delivery_status, error_message, sent_at
            FROM email_dispatch_logs
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))
        return {"logs": [dict(r) for r in cur.fetchall()]}


@router.patch("/{alert_id}")
def update_alert_incident(
    alert_id: int,
    payload: AlertIncidentUpdate,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Incident Management: updates alert status, response action, assignment, severity, or notes."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        existing = cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Alert incident not found")

        existing = dict(existing)
        new_status = payload.status or existing["status"]
        new_severity = payload.severity or existing["severity"]
        new_action = payload.action or existing["action"]
        new_assigned = payload.assigned_to if payload.assigned_to is not None else existing.get("assigned_to")
        if new_assigned == "Unassigned" or new_assigned == "":
            new_assigned = None
        new_notes = payload.incident_notes if payload.incident_notes is not None else existing.get("incident_notes")

        score, tier = _compute_priority(new_severity, existing["alert_type"], new_action, new_status, 0)

        cur.execute("""
            UPDATE alerts
            SET status = ?, severity = ?, action = ?, assigned_to = ?,
                incident_notes = ?, priority_score = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (new_status, new_severity, new_action, new_assigned, new_notes, score, alert_id))

        changes = []
        if new_status != existing["status"]:
            changes.append(f"status {existing['status']} -> {new_status}")
        if new_action != existing["action"]:
            changes.append(f"action {existing['action']} -> {new_action}")
        if new_assigned != existing.get("assigned_to"):
            changes.append(f"assigned to {new_assigned or 'Unassigned'}")
        if new_severity != existing["severity"]:
            changes.append(f"severity {existing['severity']} -> {new_severity}")

        email_res = None
        if changes:
            _create_notification(
                conn,
                alert_id,
                f"Incident #{alert_id} Updated ({existing['alert_type']})",
                f"Updated by {current_user['username']}: {', '.join(changes)}",
                "Info" if new_status == "Resolved" else new_severity,
                "Incident Workflow",
            )
            email_res = send_alert_email(
                conn,
                {
                    "id": alert_id,
                    "alert_type": existing["alert_type"],
                    "severity": new_severity,
                    "priority_tier": tier,
                    "priority_score": score,
                    "source_ip": existing["source_ip"],
                    "destination_ip": existing["destination_ip"],
                    "action": new_action,
                    "status": new_status,
                    "assigned_to": new_assigned or "Unassigned",
                    "timestamp": existing["timestamp"],
                    "description": f"Incident updated ({', '.join(changes)}). Notes: {new_notes or '-'}",
                },
                event_label="Incident Update",
            )

    log_audit_event(
        action="INCIDENT_UPDATE",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Alert",
        target_id=str(alert_id),
        details=f"Incident #{alert_id} updated: status={new_status}, action={new_action}, assigned={new_assigned or 'Unassigned'}",
        ip_address=client_ip,
    )

    return {
        "message": f"Incident #{alert_id} updated successfully.",
        "alert_id": alert_id,
        "status": new_status,
        "severity": new_severity,
        "action": new_action,
        "assigned_to": new_assigned or "Unassigned",
        "priority_score": score,
        "priority_tier": tier,
        "email_dispatch": email_res,
    }


@router.post("/{alert_id}/send-email")
def dispatch_alert_email_now(
    alert_id: int,
    payload: SendAlertEmailRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Manually dispatches an email notification for a specific alert to specified or configured recipients."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert_dict = dict(row)
        score, tier = _compute_priority(
            alert_dict["severity"],
            alert_dict["alert_type"],
            alert_dict["action"],
            alert_dict["status"] or "Open",
            0,
        )
        alert_dict["priority_score"] = score
        alert_dict["priority_tier"] = tier
        target = payload.recipient_emails or None
        email_res = send_alert_email(
            conn,
            alert_dict,
            explicit_recipients=target,
            event_label="Manual Security Alert Dispatch",
            force=True,
        )

    log_audit_event(
        action="ALERT_EMAIL_SEND",
        status="SUCCESS" if email_res.get("status") != "FAILED" else "FAILURE",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Alert",
        target_id=str(alert_id),
        details=f"Dispatched alert #{alert_id} email ({email_res.get('status')}) to {', '.join(email_res.get('recipients', []))}",
        ip_address=client_ip,
    )
    return email_res


@router.get("/notifications")
def get_security_notifications(
    limit: int = Query(30, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    """Returns security notifications and unread count."""
    with get_db() as conn:
        _ensure_bootstrap_notifications(conn)
        cur = conn.cursor()
        cur.execute("""
            SELECT id, alert_id, title, message, severity, channel, is_read, created_at
            FROM security_notifications
            ORDER BY is_read ASC, id DESC
            LIMIT ?
        """, (limit,))
        notifications = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT COUNT(*) FROM security_notifications WHERE is_read = 0")
        unread = cur.fetchone()[0]
        return {"unread_count": unread, "notifications": notifications}


@router.patch("/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: int,
    current_user: dict = Depends(get_current_user),
):
    """Marks a single security notification as read."""
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("UPDATE security_notifications SET is_read = 1 WHERE id = ?", (notification_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Notification not found")
    return {"message": "Notification marked as read"}


@router.post("/notifications/read-all")
def mark_all_notifications_read(current_user: dict = Depends(get_current_user)):
    """Marks all security notifications as read."""
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("UPDATE security_notifications SET is_read = 1 WHERE is_read = 0")
    return {"message": "All security notifications marked as read"}


@router.post("/notifications/{notification_id}/send-email")
def send_notification_to_email(
    notification_id: int,
    payload: SendAlertEmailRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Dispatches a Security Notification directly to email and logs delivery."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM security_notifications WHERE id = ?", (notification_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Security notification not found")
        notif = dict(row)
        subject = f"[NetShield AI Notification] [{notif['severity'].upper()}] {notif['title']}"
        text_body = (
            f"NetShield AI Security Notification\n"
            f"===================================\n"
            f"Title:    {notif['title']}\n"
            f"Severity: {notif['severity']}\n"
            f"Channel:  {notif['channel']}\n"
            f"Time:     {notif['created_at']}\n"
            f"Message:  {notif['message']}\n"
        )
        html_body = (
            f"<div style='font-family:Segoe UI,Arial,sans-serif;background:#0b0f19;color:#f8fafc;padding:18px;border-radius:8px;'>"
            f"<h3 style='color:#a5b4fc;margin:0 0 8px 0;'>{notif['title']}</h3>"
            f"<p style='color:#94a3b8;margin:0 0 10px 0;'>Severity: <strong>{notif['severity']}</strong> | Channel: {notif['channel']}</p>"
            f"<p style='margin:0;'>{notif['message']}</p></div>"
        )
        res = send_custom_security_email(
            conn,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            explicit_recipients=payload.recipient_emails or None,
            severity=notif["severity"],
            alert_id=notif.get("alert_id"),
            force=True,
        )

    log_audit_event(
        action="NOTIFICATION_EMAIL_SEND",
        status="SUCCESS" if res.get("status") != "FAILED" else "FAILURE",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Notification",
        target_id=str(notification_id),
        details=f"Sent security notification #{notification_id} via email ({res.get('status')}) to {', '.join(res.get('recipients', []))}",
        ip_address=client_ip,
    )
    return res
