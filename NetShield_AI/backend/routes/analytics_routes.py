from collections import Counter, defaultdict
from datetime import datetime
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
import csv
import html
import io
import json

from backend.auth import get_current_user
from backend.database import get_db
from backend.models import SendAlertEmailRequest
from backend.routes.traffic_routes import format_bytes
from backend.services.audit_service import log_audit_event
from backend.services.email_service import send_custom_security_email

router = APIRouter(prefix="/api/analytics", tags=["Analytics Dashboard"])

PORT_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit / Covert",
    5555: "Android ADB / Backdoor",
    8080: "HTTP-Alt",
}


def _build_analytics_payload(limit: int = 2000):
    with get_db() as conn:
        cur = conn.cursor()

        cur.execute("""
            SELECT id, timestamp, source_ip, destination_ip, source_port,
                   destination_port, protocol, packet_size, direction,
                   classification, info
            FROM packets
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))
        packets = [dict(r) for r in cur.fetchall()]

        cur.execute("""
            SELECT id, timestamp, alert_type, source_ip, destination_ip,
                   severity, action, status, description, priority_score
            FROM alerts
            ORDER BY id DESC
        """)
        alerts = [dict(r) for r in cur.fetchall()]

    total_packets = len(packets)
    total_bytes = sum(int(p.get("packet_size") or 0) for p in packets)
    avg_packet_size = round(total_bytes / total_packets, 1) if total_packets else 0.0
    unique_sources = len({p.get("source_ip") for p in packets if p.get("source_ip")})
    unique_destinations = len({p.get("destination_ip") for p in packets if p.get("destination_ip")})
    active_flows = len({(p.get("source_ip"), p.get("destination_ip")) for p in packets})

    # 1. Traffic Analytics (Direction, Protocols, Top Talkers)
    dir_stats = defaultdict(lambda: {"packets": 0, "bytes": 0})
    proto_stats = defaultdict(lambda: {"packets": 0, "bytes": 0, "threats": 0})
    src_stats = defaultdict(lambda: {"packets": 0, "bytes": 0, "threats": 0, "ports": set()})
    dst_stats = defaultdict(lambda: {"packets": 0, "bytes": 0, "threats": 0})
    port_threats = Counter()
    class_counts = Counter()

    for p in packets:
        size = int(p.get("packet_size") or 0)
        direction = p.get("direction") or "Incoming"
        proto = str(p.get("protocol") or "UNKNOWN").upper()
        src = p.get("source_ip") or "Unknown"
        dst = p.get("destination_ip") or "Unknown"
        dport = int(p.get("destination_port") or 0)
        cls = p.get("classification") or "Normal"
        is_threat = cls in ("Suspicious", "Malicious")

        class_counts[cls] += 1
        dir_stats[direction]["packets"] += 1
        dir_stats[direction]["bytes"] += size

        proto_stats[proto]["packets"] += 1
        proto_stats[proto]["bytes"] += size
        if is_threat:
            proto_stats[proto]["threats"] += 1

        src_stats[src]["packets"] += 1
        src_stats[src]["bytes"] += size
        if is_threat:
            src_stats[src]["threats"] += 1
            if dport:
                src_stats[src]["ports"].add(dport)
                port_threats[dport] += 1

        dst_stats[dst]["packets"] += 1
        dst_stats[dst]["bytes"] += size
        if is_threat:
            dst_stats[dst]["threats"] += 1

    direction_breakdown = [
        {
            "direction": d,
            "packet_count": info["packets"],
            "packet_share": round((info["packets"] / max(1, total_packets)) * 100, 1),
            "bytes": info["bytes"],
            "bytes_formatted": format_bytes(info["bytes"]),
        }
        for d, info in sorted(dir_stats.items(), key=lambda kv: kv[1]["packets"], reverse=True)
    ]

    protocol_analytics = [
        {
            "protocol": proto,
            "packet_count": info["packets"],
            "packet_share": round((info["packets"] / max(1, total_packets)) * 100, 1),
            "bytes": info["bytes"],
            "bytes_formatted": format_bytes(info["bytes"]),
            "threat_count": info["threats"],
        }
        for proto, info in sorted(proto_stats.items(), key=lambda kv: kv[1]["packets"], reverse=True)
    ]

    top_talkers = [
        {
            "ip": ip,
            "packet_count": info["packets"],
            "bytes_formatted": format_bytes(info["bytes"]),
            "threat_hits": info["threats"],
        }
        for ip, info in sorted(src_stats.items(), key=lambda kv: kv[1]["packets"], reverse=True)[:6]
    ]

    top_targets = [
        {
            "ip": ip,
            "packet_count": info["packets"],
            "bytes_formatted": format_bytes(info["bytes"]),
            "threat_hits": info["threats"],
        }
        for ip, info in sorted(dst_stats.items(), key=lambda kv: (kv[1]["threats"], kv[1]["packets"]), reverse=True)[:6]
    ]

    # 2. Security Metrics
    normal_count = class_counts.get("Normal", 0)
    suspicious_count = class_counts.get("Suspicious", 0)
    malicious_count = class_counts.get("Malicious", 0)
    malicious_rate = round((malicious_count / max(1, total_packets)) * 100, 2)
    suspicious_rate = round((suspicious_count / max(1, total_packets)) * 100, 2)

    total_alerts = len(alerts)
    blocked_alerts = sum(1 for a in alerts if a.get("action") == "Blocked")
    resolved_alerts = sum(1 for a in alerts if a.get("status") == "Resolved")
    open_critical = sum(
        1 for a in alerts if a.get("severity") == "Critical" and a.get("status") in ("Open", "Investigating")
    )
    mean_priority = round(
        sum(int(a.get("priority_score") or 50) for a in alerts) / total_alerts, 1
    ) if total_alerts else 0.0
    block_rate = round((blocked_alerts / max(1, total_alerts)) * 100, 1) if total_alerts else 100.0
    resolution_rate = round((resolved_alerts / max(1, total_alerts)) * 100, 1) if total_alerts else 100.0

    # Weighted Security Posture Score (0-100)
    benign_ratio = (normal_count / max(1, total_packets)) * 100.0
    posture_raw = (
        0.45 * benign_ratio
        + 0.30 * block_rate
        + 0.25 * resolution_rate
        - min(20.0, open_critical * 3.0)
    )
    security_posture_score = round(max(10.0, min(100.0, posture_raw)), 1)

    security_metrics = {
        "security_posture_score": security_posture_score,
        "malicious_traffic_rate": malicious_rate,
        "suspicious_traffic_rate": suspicious_rate,
        "alert_block_rate": block_rate,
        "incident_resolution_rate": resolution_rate,
        "mean_priority_score": mean_priority,
        "open_critical_incidents": open_critical,
        "total_alerts": total_alerts,
        "normal_packets": normal_count,
        "suspicious_packets": suspicious_count,
        "malicious_packets": malicious_count,
    }

    # 3. Attack Trend Monitoring
    buckets = defaultdict(lambda: {"normal": 0, "suspicious": 0, "malicious": 0})
    ordered = list(reversed(packets))  # oldest -> newest
    for p in ordered:
        ts = str(p.get("timestamp") or "")
        slot = ts[:13] + ":00" if len(ts) >= 13 else "Window"
        cls = p.get("classification") or "Normal"
        if cls == "Malicious":
            buckets[slot]["malicious"] += 1
        elif cls == "Suspicious":
            buckets[slot]["suspicious"] += 1
        else:
            buckets[slot]["normal"] += 1

    timeline = []
    for slot, counts in sorted(buckets.items()):
        tot = counts["normal"] + counts["suspicious"] + counts["malicious"]
        threat_tot = counts["suspicious"] + counts["malicious"]
        label = slot[5:] if len(slot) > 10 else slot
        timeline.append({
            "time_slot": label,
            "raw_slot": slot,
            "normal": counts["normal"],
            "suspicious": counts["suspicious"],
            "malicious": counts["malicious"],
            "threat_total": threat_tot,
            "attack_rate_pct": round((threat_tot / max(1, tot)) * 100, 1),
        })

    if len(timeline) >= 2:
        mid = len(timeline) // 2
        older_threats = sum(t["threat_total"] for t in timeline[:mid])
        recent_threats = sum(t["threat_total"] for t in timeline[mid:])
        ratio = (recent_threats + 1) / (older_threats + 1)
        trend_direction = "Increasing" if ratio > 1.15 else ("Decreasing" if ratio < 0.85 else "Stable")
    else:
        trend_direction = "Stable"

    peak_window = max(timeline, key=lambda t: t["threat_total"]) if timeline else {
        "time_slot": "N/A",
        "threat_total": 0,
        "attack_rate_pct": 0.0,
    }

    severity_dist = Counter(a.get("severity") or "Medium" for a in alerts)
    attack_type_counts = Counter(a.get("alert_type") or "Other" for a in alerts)
    attack_categories = [
        {
            "attack_type": name,
            "count": cnt,
            "share_pct": round((cnt / max(1, total_alerts)) * 100, 1),
        }
        for name, cnt in attack_type_counts.most_common()
    ]

    attack_trends = {
        "trend_direction": trend_direction,
        "peak_attack_window": peak_window,
        "timeline": timeline,
        "severity_distribution": {
            "Critical": severity_dist.get("Critical", 0),
            "High": severity_dist.get("High", 0),
            "Medium": severity_dist.get("Medium", 0),
            "Low": severity_dist.get("Low", 0),
        },
        "attack_categories": attack_categories,
    }

    # 4. Threat Intelligence Report
    iocs = []
    for ip, info in sorted(src_stats.items(), key=lambda kv: kv[1]["threats"], reverse=True):
        if info["threats"] <= 0:
            continue
        ports_list = sorted(info["ports"])[:5]
        risk_rating = "Critical" if info["threats"] >= 50 else ("High" if info["threats"] >= 10 else "Medium")
        iocs.append({
            "indicator": ip,
            "type": "IPv4 Source",
            "threat_packets": info["threats"],
            "total_packets": info["packets"],
            "targeted_ports": ports_list,
            "risk_rating": risk_rating,
            "recommended_action": "Block / Rate-Limit at Perimeter" if risk_rating == "Critical" else "Monitor & Correlate",
        })
        if len(iocs) >= 8:
            break

    targeted_ports = [
        {
            "port": port,
            "service": PORT_SERVICES.get(port, "Custom/App"),
            "threat_hits": hits,
        }
        for port, hits in port_threats.most_common(6)
    ]

    risk_posture = "Elevated" if security_posture_score < 65 or open_critical >= 3 else ("Guarded" if security_posture_score < 85 else "Strong")
    top_ioc = iocs[0]["indicator"] if iocs else "None"
    top_attack = attack_categories[0]["attack_type"] if attack_categories else "None"

    recommendations = []
    if open_critical > 0:
        recommendations.append(f"Prioritize triage for {open_critical} open Critical incident(s) in Alert Management.")
    if iocs:
        recommendations.append(f"Enforce perimeter firewall rules or rate-limiting on top IOC source {top_ioc} ({iocs[0]['threat_packets']} threat flows).")
    if targeted_ports:
        recommendations.append(f"Harden exposure on most targeted port {targeted_ports[0]['port']} ({targeted_ports[0]['service']}).")
    if not recommendations:
        recommendations.append("Continue baseline monitoring and periodic benchmark evaluation.")

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    threat_intel_report = {
        "report_id": f"TI-{datetime.now().strftime('%Y%m%d-%H%M')}",
        "generated_at": generated_at,
        "risk_posture": risk_posture,
        "executive_summary": (
            f"Analyzed {total_packets} telemetry flows ({format_bytes(total_bytes)}) and {total_alerts} alerts. "
            f"Security posture is {risk_posture} ({security_posture_score}/100) with {malicious_rate}% malicious traffic; "
            f"leading attack vector is {top_attack} and primary IOC is {top_ioc}."
        ),
        "indicators_of_compromise": iocs,
        "targeted_ports": targeted_ports,
        "recommendations": recommendations,
    }

    return {
        "generated_at": generated_at,
        "traffic_analytics": {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "total_bytes_formatted": format_bytes(total_bytes),
            "avg_packet_size": avg_packet_size,
            "unique_sources": unique_sources,
            "unique_destinations": unique_destinations,
            "active_flows": active_flows,
            "direction_breakdown": direction_breakdown,
            "protocol_analytics": protocol_analytics,
            "top_talkers": top_talkers,
            "top_targets": top_targets,
        },
        "security_metrics": security_metrics,
        "attack_trends": attack_trends,
        "threat_intelligence_report": threat_intel_report,
    }


@router.get("/dashboard")
def get_analytics_dashboard(
    limit: int = Query(2000, ge=50, le=10000),
    current_user: dict = Depends(get_current_user),
):
    """
    Analytics Dashboard Module:
    - Traffic analytics (volume, directions, protocols, top talkers)
    - Threat intelligence reports (IOCs, targeted ports, recommendations)
    - Security metrics (posture score, block rate, resolution rate, threat ratios)
    - Attack trend monitoring (chronological attack trends, peak windows, categories)
    """
    return _build_analytics_payload(limit=limit)


@router.get("/threat-report/export")
def export_threat_intelligence_report(
    format: str = Query("json", pattern="^(json|csv)$"),
    request: Request = None,
    current_user: dict = Depends(get_current_user),
):
    """Exports the Threat Intelligence Report as JSON or CSV and logs an audit event."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    payload = _build_analytics_payload(limit=2000)
    report = payload["threat_intelligence_report"]

    log_audit_event(
        action="THREAT_INTEL_REPORT_EXPORT",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Analytics",
        target_id=report["report_id"],
        details=f"Exported Threat Intelligence Report ({report['report_id']}) as {format.upper()}",
        ip_address=client_ip,
    )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Report ID", report["report_id"], "Generated At", report["generated_at"], "Posture", report["risk_posture"]])
        writer.writerow([])
        writer.writerow(["Indicator (IOC)", "Type", "Threat Packets", "Total Packets", "Targeted Ports", "Risk Rating", "Recommended Action"])
        for ioc in report["indicators_of_compromise"]:
            writer.writerow([
                ioc["indicator"],
                ioc["type"],
                ioc["threat_packets"],
                ioc["total_packets"],
                ";".join(str(p) for p in ioc["targeted_ports"]),
                ioc["risk_rating"],
                ioc["recommended_action"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=threat_intel_{report['report_id']}.csv"},
        )

    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=threat_intel_{report['report_id']}.json"},
    )


@router.post("/threat-report/email")
def email_threat_intelligence_report(
    payload: SendAlertEmailRequest,
    request: Request = None,
    current_user: dict = Depends(get_current_user),
):
    """Sends the Analytics Threat Intelligence Report & security notification to email."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    data = _build_analytics_payload(limit=2000)
    report = data["threat_intelligence_report"]
    sm = data["security_metrics"]
    at = data["attack_trends"]

    subject = f"[NetShield AI Analytics] Threat Intelligence Report {report['report_id']} ({report['risk_posture']})"
    iocs_lines = "\n".join(
        f"- {i['indicator']} ({i['risk_rating']}): {i['threat_packets']} threat flows -> {i['recommended_action']}"
        for i in report["indicators_of_compromise"][:5]
    ) or "- None detected"
    recs_lines = "\n".join(f"- {r}" for r in report["recommendations"])

    text_body = (
        f"NetShield AI Threat Intelligence Report ({report['report_id']})\n"
        f"Generated At:          {report['generated_at']}\n"
        f"Risk Posture:          {report['risk_posture']} ({sm['security_posture_score']}/100)\n"
        f"Malicious Traffic:     {sm['malicious_traffic_rate']}%\n"
        f"Attack Trend:          {at['trend_direction']}\n\n"
        f"Executive Summary:\n{report['executive_summary']}\n\n"
        f"Top Indicators of Compromise (IOCs):\n{iocs_lines}\n\n"
        f"Recommendations:\n{recs_lines}\n"
    )
    iocs_html = "".join(
        f"<li><code>{html.escape(str(i['indicator']))}</code> ({html.escape(str(i['risk_rating']))}) — {i['threat_packets']} threat flows</li>"
        for i in report["indicators_of_compromise"][:5]
    ) or "<li>None detected</li>"
    html_body = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;background:#0b0f19;color:#f8fafc;padding:20px;border-radius:10px;">
      <h2 style="color:#a5b4fc;margin:0 0 8px 0;">NetShield AI Threat Intelligence Report ({html.escape(report['report_id'])})</h2>
      <p style="color:#94a3b8;margin:0 0 12px 0;">Posture: <strong>{html.escape(report['risk_posture'])} ({sm['security_posture_score']}/100)</strong> | Trend: <strong>{html.escape(at['trend_direction'])}</strong></p>
      <p style="margin:0 0 14px 0;">{html.escape(report['executive_summary'])}</p>
      <h4 style="color:#f87171;margin:0 0 6px 0;">Top IOCs</h4>
      <ul style="margin:0 0 12px 18px;padding:0;">{iocs_html}</ul>
    </div>
    """

    severity = "Critical" if report["risk_posture"] == "Elevated" else "High"
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO security_notifications (alert_id, title, message, severity, channel, is_read)
            VALUES (NULL, ?, ?, ?, 'Analytics Report', 0)
        """, (
            f"Threat Intelligence Report {report['report_id']} ({report['risk_posture']})",
            f"Security Posture {sm['security_posture_score']}/100 · Attack Trend: {at['trend_direction']}",
            severity,
        ))
        email_res = send_custom_security_email(
            conn,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            explicit_recipients=payload.recipient_emails or None,
            severity=severity,
            alert_id=None,
            force=True,
        )

    log_audit_event(
        action="THREAT_INTEL_REPORT_EMAIL",
        status="SUCCESS" if email_res.get("status") != "FAILED" else "FAILURE",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Analytics",
        target_id=report["report_id"],
        details=f"Dispatched Threat Intelligence Report {report['report_id']} via email ({email_res.get('status')})",
        ip_address=client_ip,
    )
    return email_res
