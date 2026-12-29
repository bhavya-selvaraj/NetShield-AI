from collections import Counter
from datetime import datetime
import json
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.auth import get_current_user
from backend.database import get_db
from backend.models import AITrainRequest, AIWorkflowRequest
from backend.routes.alert_routes import _compute_priority, _create_notification
from backend.services.ai_detection_service import (
    analyze_behavior,
    classify_dataset_flows,
    load_or_train_bundle,
    load_unified_dataset,
    run_prediction_workflow,
    train_ai_detection_model,
)
from backend.services.audit_service import log_audit_event
from backend.services.email_service import send_alert_email

router = APIRouter(prefix="/api/ai-detection", tags=["AI Detection Module"])


def _record_training_run(bundle: dict, trained_by: str):
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO ai_model_runs (
                dataset_name, algorithm, samples_count, accuracy,
                precision_score, recall_score, f1_score,
                classes_json, feature_importance_json, trained_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            bundle["dataset_name"],
            bundle["algorithm"],
            bundle["samples_count"],
            bundle["metrics"]["accuracy"],
            bundle["metrics"]["precision"],
            bundle["metrics"]["recall"],
            bundle["metrics"]["f1_score"],
            json.dumps(bundle["classes"]),
            json.dumps(bundle["feature_importance"]),
            trained_by,
        ))


def _load_training_history(limit: int = 10):
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, dataset_name, algorithm, samples_count, accuracy,
                   precision_score, recall_score, f1_score, trained_by, created_at
            FROM ai_model_runs
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))
        return [dict(r) for r in cur.fetchall()]


def _build_behavioral_summary(classified_records: list) -> dict:
    signal_counts = Counter()
    for rec in classified_records:
        for sig in rec.get("behavior_signals", []):
            signal_counts[sig] += 1

    return {
        "top_signals": [{"signal": s, "count": c} for s, c in signal_counts.most_common(8)],
        "high_risk_behaviors": [
            r for r in classified_records if r["behavior_score"] >= 50
        ][:12],
    }


@router.get("/overview")
def get_ai_detection_overview(
    dataset: str = Query("combined", pattern="^(cicids2017|unsw-nb15|combined)$"),
    current_user: dict = Depends(get_current_user),
):
    """
    AI Detection Module overview:
    - Machine learning model training state & history (CICIDS2017 & UNSW-NB15)
    - Attack classification across benchmark flows
    - Behavioral analysis signals
    - Sample presets for Prediction Workflows
    """
    bundle = load_or_train_bundle()
    history = _load_training_history(10)
    if not history:
        _record_training_run(bundle, bundle.get("trained_by", "Auto-Bootstrap"))
        history = _load_training_history(10)

    classification = classify_dataset_flows(dataset_name=dataset, bundle=bundle)
    behavioral = _build_behavioral_summary(classification["records"])
    presets = load_unified_dataset("combined")

    return {
        "active_model": {
            "dataset_name": bundle["dataset_name"],
            "algorithm": bundle["algorithm"],
            "algorithm_key": bundle.get("algorithm_key", "random_forest"),
            "samples_count": bundle["samples_count"],
            "metrics": bundle["metrics"],
            "classes": bundle["classes"],
            "feature_importance": bundle["feature_importance"],
            "trained_by": bundle.get("trained_by", "System"),
        },
        "training_history": history,
        "classification": classification,
        "behavioral_analysis": behavioral,
        "workflow_presets": [
            {
                "record_ref": p["record_ref"],
                "source_dataset": p["source_dataset"],
                "raw_label": p["raw_label"],
                "source_ip": p["source_ip"],
                "destination_ip": p["destination_ip"],
                "protocol": p["protocol"],
                "destination_port": int(p["destination_port"]),
                "duration_ms": p["duration_ms"],
                "fwd_packets": p["fwd_packets"],
                "bwd_packets": p["bwd_packets"],
                "fwd_bytes": p["fwd_bytes"],
                "bwd_bytes": p["bwd_bytes"],
                "bytes_per_sec": p["bytes_per_sec"],
                "packets_per_sec": p["packets_per_sec"],
                "state": p["state"],
            }
            for p in presets
        ],
    }


@router.post("/train")
def train_model_endpoint(
    payload: AITrainRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Trains the AI Detection ML models on CICIDS2017, UNSW-NB15, or Combined datasets."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    try:
        bundle = train_ai_detection_model(
            dataset_name=payload.dataset_name,
            algorithm=payload.algorithm,
            cv_folds=payload.cv_folds,
            trained_by=current_user["username"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    _record_training_run(bundle, current_user["username"])
    classification = classify_dataset_flows(dataset_name=payload.dataset_name, bundle=bundle)
    behavioral = _build_behavioral_summary(classification["records"])
    history = _load_training_history(10)

    log_audit_event(
        action="AI_MODEL_TRAIN",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="AIModel",
        target_id=f"{payload.dataset_name}:{payload.algorithm}",
        details=(
            f"Trained {bundle['algorithm']} on {payload.dataset_name} ({bundle['samples_count']} flows) — "
            f"Accuracy {bundle['metrics']['accuracy']}%, F1 {bundle['metrics']['f1_score']}%"
        ),
        ip_address=client_ip,
    )

    return {
        "message": f"Trained {bundle['algorithm']} on {payload.dataset_name.upper()} (Accuracy: {bundle['metrics']['accuracy']}%)",
        "active_model": {
            "dataset_name": bundle["dataset_name"],
            "algorithm": bundle["algorithm"],
            "algorithm_key": bundle.get("algorithm_key", payload.algorithm),
            "samples_count": bundle["samples_count"],
            "metrics": bundle["metrics"],
            "classes": bundle["classes"],
            "feature_importance": bundle["feature_importance"],
            "trained_by": bundle.get("trained_by", current_user["username"]),
        },
        "training_history": history,
        "classification": classification,
        "behavioral_analysis": behavioral,
    }


@router.post("/workflow")
def execute_prediction_workflow(
    payload: AIWorkflowRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """
    Executes the 4-stage AI Detection Prediction Workflow on a flow and optionally
    escalates detected attacks into Module 5 (Alert Management + Email).
    """
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    bundle = load_or_train_bundle()
    result = run_prediction_workflow(payload.model_dump(), bundle=bundle)

    escalated_alert = None
    if payload.escalate_alert and result["verdict"] == "Attack Detected":
        severity = "Critical" if result["combined_risk_score"] >= 75 else "High"
        action = "Blocked" if severity == "Critical" else "Flagged"
        score, tier = _compute_priority(severity, result["predicted_class"], action, "Open", 5)
        now_str = datetime.now().strftime("%b %d, %Y %H:%M:%S")
        desc = (
            f"AI Detection Workflow ({bundle['algorithm']} / {bundle['dataset_name']}): "
            f"{result['predicted_class']} ({result['attack_probability']}% prob, behavior {result['behavior_score']}/100)"
        )
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO alerts (timestamp, alert_type, source_ip, destination_ip, severity, action, status, description, priority_score, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?, CURRENT_TIMESTAMP)
            """, (now_str, result["predicted_class"], payload.source_ip, payload.destination_ip, severity, action, desc, score))
            alert_id = cur.lastrowid
            _create_notification(
                conn,
                alert_id,
                f"AI Workflow {severity} Alert: {result['predicted_class']}",
                f"{payload.source_ip} -> {payload.destination_ip}:{payload.destination_port} ({tier})",
                severity,
                "AI Detection Workflow",
            )
            email_res = send_alert_email(
                conn,
                {
                    "id": alert_id,
                    "alert_type": result["predicted_class"],
                    "severity": severity,
                    "priority_tier": tier,
                    "priority_score": score,
                    "source_ip": payload.source_ip,
                    "destination_ip": payload.destination_ip,
                    "action": action,
                    "status": "Open",
                    "assigned_to": "Unassigned",
                    "timestamp": now_str,
                    "description": desc,
                },
                event_label="AI Detection Alert",
            )
        escalated_alert = {"alert_id": alert_id, "priority_tier": tier, "email_status": email_res["status"]}

    log_audit_event(
        action="AI_PREDICTION_WORKFLOW",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="AIWorkflow",
        target_id=result["predicted_class"],
        details=f"Executed AI workflow on {payload.source_ip}->{payload.destination_ip}:{payload.destination_port}: {result['verdict']} ({result['attack_probability']}%)",
        ip_address=client_ip,
    )

    result["escalated_alert"] = escalated_alert
    return result


@router.post("/workflow/batch-telemetry")
def run_workflow_on_stored_telemetry(
    limit: int = Query(50, ge=5, le=200),
    current_user: dict = Depends(get_current_user),
):
    """Applies the trained CICIDS2017/UNSW-NB15 AI Detection workflow to stored network packets."""
    bundle = load_or_train_bundle()
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, timestamp, source_ip, destination_ip, destination_port,
                   protocol, packet_size, direction, classification
            FROM packets
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))
        packets = [dict(r) for r in cur.fetchall()]

    if not packets:
        return {"total_processed": 0, "attacks_detected": 0, "results": []}

    results = []
    attacks = 0
    for p in packets:
        size = float(p.get("packet_size") or 128)
        flow_payload = {
            "destination_port": int(p.get("destination_port") or 0),
            "protocol": p.get("protocol") or "TCP",
            "duration_ms": 15.0 if size > 1000 else 2.0,
            "fwd_packets": max(1.0, round(size / 256.0)),
            "bwd_packets": 0.0 if p.get("classification") == "Malicious" else 1.0,
            "fwd_bytes": size,
            "bwd_bytes": 0.0 if p.get("classification") == "Malicious" else round(size * 0.6),
        }
        wf = run_prediction_workflow(flow_payload, bundle=bundle)
        if wf["verdict"] == "Attack Detected":
            attacks += 1
        results.append({
            "packet_id": p["id"],
            "timestamp": str(p.get("timestamp") or ""),
            "source_ip": p["source_ip"],
            "destination_ip": p["destination_ip"],
            "protocol": p["protocol"],
            "destination_port": int(p.get("destination_port") or 0),
            "stored_label": p["classification"],
            "verdict": wf["verdict"],
            "predicted_class": wf["predicted_class"],
            "attack_probability": wf["attack_probability"],
            "behavior_status": wf["behavior_status"],
            "combined_risk_score": wf["combined_risk_score"],
        })

    return {
        "total_processed": len(results),
        "attacks_detected": attacks,
        "benign_detected": len(results) - attacks,
        "model": f"{bundle['algorithm']} ({bundle['dataset_name']})",
        "results": results[:30],
    }
