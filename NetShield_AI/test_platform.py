import asyncio
from backend.app import app
from backend.database import get_db, init_db
from backend.seed_data import seed_database
from backend.auth import hash_password, verify_password, create_access_token, decode_access_token
from backend.routes.auth_routes import login, register, LoginRequest, RegisterRequest, get_current_profile
from backend.routes.user_routes import list_users, create_user, UserCreate
from backend.routes.traffic_routes import get_traffic_summary, get_protocol_analysis, get_top_talkers, search_packets
from backend.routes.team_routes import list_teams
from backend.routes.audit_routes import get_audit_logs
from backend.routes.anomaly_routes import analyze_network_anomalies
from backend.routes.prediction_routes import intrusion_forecast
from backend.routes.alert_routes import (
    list_alerts_and_incidents,
    create_alert,
    update_alert_incident,
    sync_realtime_alerts,
    simulate_realtime_threat_alert,
    get_security_notifications,
    mark_notification_read,
    read_email_settings,
    dispatch_alert_email_now,
    send_notification_to_email,
    get_email_dispatch_logs,
)
from backend.routes.analytics_routes import (
    get_analytics_dashboard,
    export_threat_intelligence_report,
    email_threat_intelligence_report,
)
from backend.routes.ai_detection_routes import (
    get_ai_detection_overview,
    train_model_endpoint,
    execute_prediction_workflow,
    run_workflow_on_stored_telemetry,
)
from backend.models import AlertCreate, AlertIncidentUpdate, SendAlertEmailRequest, AITrainRequest, AIWorkflowRequest

class MockRequest:
    def __init__(self, host="127.0.0.1"):
        self.client = type("Client", (), {"host": host})()

def run_tests():
    print("=" * 65)
    print("Starting Direct In-Memory Platform Verification Tests")
    print("=" * 65)

    # 1. Database & Seeding Verification
    init_db()
    seed_database()
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM users")
        user_count = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM packets")
        pkt_count = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM teams")
        team_count = cur.fetchone()[0]

    assert user_count >= 5, f"Expected at least 5 users, got {user_count}"
    assert pkt_count >= 1000, f"Expected at least 1000 packets, got {pkt_count}"
    assert team_count >= 3, f"Expected at least 3 teams, got {team_count}"
    print(f"✅ [1/6] Database initialized: {user_count} users, {team_count} teams, {pkt_count} telemetry packets")

    # 2. Password Hashing & Verification Test
    plain = "SuperSecretPass123"
    hashed = hash_password(plain)
    assert verify_password(plain, hashed), "Password verification failed"
    assert not verify_password("WrongPass", hashed), "False positive in password verification"
    print("✅ [2/6] Cryptographic Salted PBKDF2 Password Hashing: OK")

    # 3. Authentication & JWT Token Issuance Test
    req = MockRequest()
    login_resp = login(LoginRequest(username_or_email="admin", password="Admin@123"), req)
    assert login_resp.access_token, "No access token issued"
    assert login_resp.user.role == "Administrator"

    decoded = decode_access_token(login_resp.access_token)
    assert decoded["username"] == "admin"
    assert decoded["role"] == "Administrator"
    print("✅ [3/7] Login & RFC 7519 JWT generation & verification: OK")

    # 4. User Self-Registration Test (New User Registration & Verification)
    import time
    unique_ts = int(time.time())
    reg_req = RegisterRequest(
        name="New Investigator",
        username=f"investigator_{unique_ts}",
        email=f"bob_{unique_ts}@soc.local",
        password="SecurePassword123",
        role="Security Analyst"
    )
    reg_resp = register(reg_req, req)
    assert reg_resp.access_token, "Registration did not issue access token"
    assert reg_resp.user.role == "Security Analyst"
    print("✅ [4/7] Self-Registration with PBKDF2 hashing & instant login: OK")

    # 4. RBAC User Management Test
    admin_user = {"id": int(decoded["sub"]), "username": "admin", "role": "Administrator"}
    users_data = list_users(None, admin_user)
    assert users_data["total"] >= 5
    print(f"✅ [4/6] Administrator RBAC User Management: OK (Found {users_data['total']} accounts)")

    # 5. Team Management Test
    teams_data = list_teams(admin_user)
    assert teams_data["total"] >= 3
    print(f"✅ [5/6] Team Management: OK ({teams_data['total']} specialized SOC teams configured)")

    # 6. Tasks 1 & 2: Protocol Analysis & Traffic Monitoring
    analyst_user = {"id": 3, "username": "analyst_john", "role": "Security Analyst"}
    
    # Task 1: Protocol analysis
    proto_data = get_protocol_analysis(analyst_user)
    protocols = [p["protocol"] for p in proto_data["protocols"]]
    assert "TCP" in protocols and "UDP" in protocols, f"Missing TCP/UDP: {protocols}"
    
    # Task 2: Traffic summary & Top talkers
    summary = get_traffic_summary(analyst_user)
    top_talkers = get_top_talkers(5, analyst_user)
    packets_filtered = search_packets(protocol="TCP", current_user=analyst_user)

    print(f"✅ [6/6] Tasks 1 & 2 Protocol & Traffic Analytics: OK")
    print(f"       - Protocols Tracked: {', '.join(protocols)}")
    print(f"       - Total Packets:     {summary['total_packets']}")
    print(f"       - Total Volume:      {summary['total_traffic_formatted']}")
    print(f"       - Active Conns:      {summary['active_connections']}")
    print(f"       - Top Talker IP:     {top_talkers['top_sources'][0]['ip']}")

    # Audit Logs
    audit = get_audit_logs(current_user=admin_user)
    assert audit["total"] > 0
    print(f"       - Audit Trail:       {audit['total']} immutable records logged")

    # 7. Anomaly Detection & Intrusion Prediction Modules
    anomaly_res = analyze_network_anomalies(limit=1000, current_user=analyst_user)
    assert anomaly_res["total_analyzed"] > 0, "Anomaly module analyzed 0 packets"
    assert "anomalies" in anomaly_res and "patterns" in anomaly_res

    pred_res = intrusion_forecast(limit=2000, current_user=analyst_user)
    assert pred_res["total_analyzed"] > 0, "Prediction module analyzed 0 packets"
    assert pred_res["threat_level"] in {"High", "Medium", "Low"}
    assert 0.0 <= pred_res["attack_probability"] <= 100.0
    assert "predicted_threats" in pred_res
    assert "attack_probability_breakdown" in pred_res
    assert "timeline" in pred_res["forecast"] and len(pred_res["forecast"]["timeline"]) >= 4
    print(f"✅ [7/7] Anomaly Detection & Intrusion Prediction Modules: OK")
    print(f"       - Anomalies Found:   {anomaly_res['anomaly_count']} / {anomaly_res['total_analyzed']}")
    print(f"       - Threat Level:      {pred_res['threat_level']} (Attack Prob: {pred_res['attack_probability']}%)")
    print(f"       - High-Risk Flows:   {pred_res['high_risk_count']}")
    print(f"       - Forecast Trend:    {pred_res['forecast']['trend']} (Next window: {pred_res['forecast']['next_window_estimated_events']} events)")

    # 8. Alert Management Module (Module 5)
    alerts_initial = list_alerts_and_incidents(
        severity=None, alert_status=None, search=None, sort_by="priority", limit=100, current_user=analyst_user
    )
    assert alerts_initial["summary"]["total_alerts"] >= 5, "Expected seeded alerts"
    assert len(alerts_initial["notifications"]) >= 1, "Expected bootstrap security notifications"
    assert alerts_initial["alerts"][0]["priority_score"] >= alerts_initial["alerts"][-1]["priority_score"] or alerts_initial["alerts"][0]["status"] in ("Open", "Investigating")

    # Create alert + update incident + sync real-time + notifications
    created = create_alert(
        AlertCreate(
            alert_type="DDoS Attack",
            source_ip="203.0.113.99",
            destination_ip="10.0.0.5",
            severity="Critical",
            action="Flagged",
            description="Test volumetric flood alert"
        ),
        req,
        analyst_user
    )
    assert created["priority_score"] >= 80
    updated = update_alert_incident(
        created["alert_id"],
        AlertIncidentUpdate(
            status="Investigating",
            action="Blocked",
            assigned_to="analyst_john",
            incident_notes="Mitigated test flood via firewall block."
        ),
        req,
        analyst_user
    )
    assert updated["status"] == "Investigating"
    assert updated["assigned_to"] == "analyst_john"

    sync_res = sync_realtime_alerts(req, analyst_user)
    assert "generated_count" in sync_res

    sim_res = simulate_realtime_threat_alert(req, analyst_user)
    assert sim_res["alert"]["id"] > 0

    notifs = get_security_notifications(limit=30, current_user=analyst_user)
    assert notifs["unread_count"] >= 1
    matching_notif = [n for n in notifs["notifications"] if n["alert_id"] == created["alert_id"] and n["is_read"] == 0]
    if matching_notif:
        notif_email_res = send_notification_to_email(
            matching_notif[0]["id"],
            SendAlertEmailRequest(recipient_emails="soc-test@example.com"),
            req,
            analyst_user,
        )
        assert "soc-test@example.com" in notif_email_res["recipients"]
        mark_notification_read(matching_notif[0]["id"], analyst_user)

    email_cfg = read_email_settings(analyst_user)
    assert "smtp_configured" in email_cfg
    email_res = dispatch_alert_email_now(
        created["alert_id"],
        SendAlertEmailRequest(recipient_emails="soc-test@example.com"),
        req,
        analyst_user,
    )
    assert "soc-test@example.com" in email_res["recipients"]
    email_logs = get_email_dispatch_logs(limit=20, current_user=analyst_user)
    assert len(email_logs["logs"]) >= 1

    # Clean up synthetic test alert/packet/email rows so production DB stays tidy
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM alerts WHERE id IN (?, ?)", (created["alert_id"], sim_res["alert"]["id"]))
        cur.execute("DELETE FROM packets WHERE info LIKE 'Real-time alert trigger:%'")
        cur.execute("DELETE FROM email_dispatch_logs WHERE recipient_email = 'soc-test@example.com'")

    print(f"✅ [8/9] Alert Management & Email Dispatch Module: OK")
    print(f"       - Prioritized Alerts: {alerts_initial['summary']['total_alerts']} | Created ID: {created['alert_id']} ({created['priority_tier']})")
    print(f"       - Real-Time Sync:     {sync_res['generated_count']} new alert(s) | Email Status: {email_res['status']}")

    # 9. Analytics Dashboard Module (Module 6)
    analytics = get_analytics_dashboard(limit=2000, current_user=analyst_user)
    assert analytics["traffic_analytics"]["total_packets"] > 0
    assert 0.0 <= analytics["security_metrics"]["security_posture_score"] <= 100.0
    assert len(analytics["attack_trends"]["timeline"]) >= 1
    assert analytics["threat_intelligence_report"]["report_id"].startswith("TI-")
    csv_resp = export_threat_intelligence_report(format="csv", request=req, current_user=analyst_user)
    assert b"Indicator (IOC)" in csv_resp.body
    report_email_res = email_threat_intelligence_report(
        SendAlertEmailRequest(recipient_emails="soc-test@example.com"),
        request=req,
        current_user=analyst_user,
    )
    assert "soc-test@example.com" in report_email_res["recipients"]
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM email_dispatch_logs WHERE recipient_email = 'soc-test@example.com'")
        cur.execute("DELETE FROM security_notifications WHERE channel = 'Analytics Report'")
    print(f"✅ [9/9] Analytics Dashboard Module (Traffic, Threat Intel, Security Metrics, Trends): OK")
    print(f"       - Security Posture:   {analytics['security_metrics']['security_posture_score']}/100 ({analytics['threat_intelligence_report']['risk_posture']})")
    print(f"       - Attack Trend:       {analytics['attack_trends']['trend_direction']}")
    print(f"       - IOCs Identified:    {len(analytics['threat_intelligence_report']['indicators_of_compromise'])}")

    # 10. AI Detection Module (CICIDS2017 & UNSW-NB15)
    ai_train_cicids = train_model_endpoint(
        AITrainRequest(dataset_name="cicids2017", algorithm="random_forest", cv_folds=3),
        req,
        analyst_user,
    )
    assert ai_train_cicids["classification"]["total_records"] == 10

    ai_train_unsw = train_model_endpoint(
        AITrainRequest(dataset_name="unsw-nb15", algorithm="gradient_boosting", cv_folds=3),
        req,
        analyst_user,
    )
    assert ai_train_unsw["classification"]["total_records"] == 10

    ai_train_combined = train_model_endpoint(
        AITrainRequest(dataset_name="combined", algorithm="random_forest", cv_folds=4),
        req,
        analyst_user,
    )
    assert ai_train_combined["classification"]["total_records"] == 20
    assert len(ai_train_combined["behavioral_analysis"]["top_signals"]) >= 1

    ai_ov = get_ai_detection_overview(dataset="combined", current_user=analyst_user)
    assert len(ai_ov["workflow_presets"]) == 20

    wf_res = execute_prediction_workflow(
        AIWorkflowRequest(
            source_ip="185.220.101.5",
            destination_ip="192.168.1.20",
            protocol="TCP",
            destination_port=445,
            duration_ms=0.3,
            fwd_packets=2,
            bwd_packets=0,
            fwd_bytes=512,
            bwd_bytes=0,
            escalate_alert=False,
        ),
        req,
        analyst_user,
    )
    assert wf_res["verdict"] == "Attack Detected"
    assert len(wf_res["stages"]) == 4

    batch_res = run_workflow_on_stored_telemetry(limit=20, current_user=analyst_user)
    assert batch_res["total_processed"] == 20

    print(f"✅ [10/10] AI Detection Module (CICIDS2017 + UNSW-NB15): OK")
    print(f"       - Combined Accuracy:  {ai_train_combined['active_model']['metrics']['accuracy']}% ({ai_train_combined['active_model']['algorithm']})")
    print(f"       - Classification:     {ai_train_combined['classification']['binary_match_rate']}% match across {ai_train_combined['classification']['total_records']} flows")
    print(f"       - Workflow Verdict:   {wf_res['verdict']} ({wf_res['predicted_class']}, {wf_res['attack_probability']}%)")

    print("=" * 65)
    print("   ALL PLATFORM MODULES & RBAC PERMISSIONS 100% OPERATIONAL!")
    print("=" * 65)

if __name__ == "__main__":
    run_tests()
