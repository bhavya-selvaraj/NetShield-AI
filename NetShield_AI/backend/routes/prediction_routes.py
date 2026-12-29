from collections import Counter, defaultdict
from datetime import datetime
from fastapi import APIRouter, Depends, Query
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from backend.auth import get_current_user
from backend.database import get_db

router = APIRouter(prefix="/api/prediction", tags=["Intrusion Prediction"])

SENSITIVE_PORTS = {21, 22, 23, 445, 3389, 4444, 5555}

THREAT_MITIGATIONS = {
    "Brute Force / Admin Access": "Enforce MFA, rate-limit authentication, and restrict administrative port exposure.",
    "DDoS / Volumetric Flood": "Apply rate-limiting/upstream scrubbing and monitor source burst thresholds.",
    "Port Scan / Reconnaissance": "Review firewall deny rules and correlate scanning source across subnets.",
    "Data Exfiltration / Large Payload": "Inspect outbound payload destination and verify DLP policies.",
    "Protocol Anomaly / Covert Channel": "Perform deep packet inspection on unclassified protocol traffic.",
    "Elevated Behavioral Risk": "Triage correlated alerts and validate host integrity.",
}


def _load_packets(limit: int):
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, timestamp, source_ip, destination_ip, source_port,
                   destination_port, protocol, packet_size, direction,
                   classification, info
            FROM packets ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cur.fetchall()]


def _parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(tzinfo=None)
    except (ValueError, TypeError):
        return None


def _train_probability_model(packets, src_counts, dst_port_fanout):
    """
    Train an in-memory RandomForestClassifier with out-of-fold probability estimates
    when telemetry contains at least 20 records and both benign and elevated labels.
    Returns (probabilities_0_to_100, model_description).
    """
    if len(packets) < 20:
        return None, "Heuristic risk engine (minimum 20 records for ML probability calibration)"

    y = np.array([
        1 if str(p.get("classification") or "").lower() in {"suspicious", "malicious"} else 0
        for p in packets
    ])
    pos_count = int(y.sum())
    neg_count = int(len(y) - pos_count)
    if pos_count < 3 or neg_count < 3:
        return None, "Heuristic risk engine (single-class telemetry; using rule-based scoring)"

    protocol_values = sorted({str(p.get("protocol") or "UNKNOWN").upper() for p in packets})
    features = []
    for p in packets:
        proto = str(p.get("protocol") or "UNKNOWN").upper()
        src = p.get("source_ip")
        features.append([
            float(p.get("packet_size") or 0),
            float(p.get("source_port") or 0),
            float(p.get("destination_port") or 0),
            float(src_counts.get(src, 0)),
            float(len(dst_port_fanout.get(src, ()))),
            float(p.get("direction") == "Incoming"),
            float(p.get("direction") == "Outgoing"),
            *[1.0 if proto == val else 0.0 for val in protocol_values],
        ])

    X = np.asarray(features, dtype=float)
    n_splits = min(5, pos_count, neg_count)
    clf = RandomForestClassifier(
        n_estimators=80, max_depth=6, random_state=42, class_weight="balanced"
    )
    if n_splits >= 2:
        cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
        probs = cross_val_predict(clf, X, y, cv=cv, method="predict_proba")[:, 1]
    else:
        clf.fit(X, y)
        probs = clf.predict_proba(X)[:, 1]

    return [round(float(prob) * 100.0, 1) for prob in probs], "Hybrid Random Forest + Heuristic Risk Engine"


def _build_forecast(packets, scored_by_id):
    """
    Group telemetry chronologically into time buckets using parsed timestamps
    and extrapolate 3 upcoming forecast windows via linear trend regression.
    """
    if len(packets) < 4:
        return {
            "next_window_estimated_events": 0,
            "trend": "Insufficient history",
            "slope": 0.0,
            "confidence": "Low",
            "method": "Chronological linear trend extrapolation",
            "timeline": [],
        }

    # Sort oldest -> newest for chronological bucketing
    timed = []
    for idx, p in enumerate(packets):
        dt = _parse_time(p.get("timestamp"))
        timed.append((dt if dt is not None else datetime.min, -idx, p))
    timed.sort(key=lambda item: (item[0], item[1]))
    ordered = [item[2] for item in timed]

    num_buckets = min(6, max(2, len(ordered) // 4))
    bucket_size = max(1, len(ordered) // num_buckets)
    buckets = []
    for i in range(num_buckets):
        start = i * bucket_size
        end = len(ordered) if i == num_buckets - 1 else (i + 1) * bucket_size
        chunk = ordered[start:end]
        if not chunk:
            continue
        first_dt = _parse_time(chunk[0].get("timestamp"))
        label = first_dt.strftime("%b %d %H:%M") if first_dt else f"W{i + 1}"
        events = 0
        risk_sum = 0.0
        for pkt in chunk:
            lbl = str(pkt.get("classification") or "").lower()
            pkt_risk = scored_by_id.get(pkt.get("id"), 0)
            risk_sum += pkt_risk
            if lbl in {"suspicious", "malicious"} or pkt_risk >= 35:
                events += 1
        buckets.append({
            "label": label,
            "observed_events": events,
            "forecasted_events": None,
            "avg_risk": round(risk_sum / len(chunk), 1),
            "is_forecast": False,
        })

    if len(buckets) < 2:
        last_events = buckets[0]["observed_events"] if buckets else 0
        return {
            "next_window_estimated_events": last_events,
            "trend": "Insufficient history",
            "slope": 0.0,
            "confidence": "Low",
            "method": "Chronological linear trend extrapolation",
            "timeline": buckets,
        }

    y_vals = np.array([b["observed_events"] for b in buckets], dtype=float)
    x_vals = np.arange(len(buckets), dtype=float)
    slope, intercept = np.polyfit(x_vals, y_vals, 1)

    recent_avg = float(np.mean(y_vals[len(y_vals) // 2:]))
    older_avg = float(np.mean(y_vals[: max(1, len(y_vals) // 2)]))
    ratio = (recent_avg + 1.0) / (older_avg + 1.0)
    if slope > 0.5 or ratio > 1.20:
        trend = "Increasing"
    elif slope < -0.5 or ratio < 0.80:
        trend = "Decreasing"
    else:
        trend = "Stable"

    forecast_points = []
    last_dt = _parse_time(ordered[-1].get("timestamp")) or datetime.now()
    step_delta = (last_dt - (_parse_time(ordered[0].get("timestamp")) or last_dt)) / max(1, len(buckets))
    for step in range(1, 4):
        idx_f = len(buckets) - 1 + step
        est = max(0, round(float(slope * idx_f + intercept)))
        est_risk = round(min(100.0, max(0.0, float(np.mean([b["avg_risk"] for b in buckets])) + slope * step * 1.5)), 1)
        f_dt = last_dt + (step_delta * step)
        forecast_points.append({
            "label": f"{f_dt.strftime('%b %d %H:%M')} (+{step}W)",
            "observed_events": None,
            "forecasted_events": est,
            "avg_risk": est_risk,
            "is_forecast": True,
        })

    # Connect last observed point to first forecast line smoothly
    timeline = buckets + forecast_points
    confidence = "High" if len(ordered) >= 200 else ("Medium" if len(ordered) >= 40 else "Low")

    return {
        "next_window_estimated_events": forecast_points[0]["forecasted_events"],
        "trend": trend,
        "slope": round(float(slope), 2),
        "confidence": confidence,
        "method": f"Chronological {len(buckets)}-window linear trend extrapolation (+3 forecast horizon)",
        "timeline": timeline,
    }


@router.get("/forecast")
def intrusion_forecast(
    limit: int = Query(2000, ge=10, le=10000),
    current_user: dict = Depends(get_current_user)
):
    """
    Intrusion Prediction Module:
    - Threat prediction (predicted threat categories + hybrid ML/rule model)
    - Attack probability analysis (overall & per-vector probability breakdown)
    - Risk scoring (0-100 score per flow, risk distribution, top risky sources & targets)
    - Intrusion forecasting (chronological multi-window trend extrapolation)
    """
    packets = _load_packets(limit)
    if not packets:
        return {
            "total_analyzed": 0,
            "average_risk": 0,
            "high_risk_count": 0,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "threat_level": "Insufficient data",
            "attack_probability": 0,
            "model": "No telemetry available",
            "risk_distribution": {"High": 0, "Medium": 0, "Low": 0},
            "predicted_threats": [],
            "attack_probability_breakdown": [],
            "forecast": {
                "next_window_estimated_events": 0,
                "trend": "No data",
                "slope": 0.0,
                "confidence": "Low",
                "method": "No telemetry available",
                "timeline": [],
            },
            "top_sources": [],
            "top_targets": [],
            "predictions": [],
            "message": "Import a benchmark dataset or collect network telemetry first."
        }

    src_counts = Counter(p.get("source_ip") for p in packets if p.get("source_ip"))
    dst_port_fanout = defaultdict(set)
    for p in packets:
        if p.get("source_ip") and p.get("destination_port"):
            dst_port_fanout[p["source_ip"]].add(int(p["destination_port"]))

    ml_probs, model_desc = _train_probability_model(packets, src_counts, dst_port_fanout)
    high_activity_threshold = max(10, int(len(packets) * 0.20))

    scored = []
    scored_by_id = {}
    risk_distribution = Counter({"High": 0, "Medium": 0, "Low": 0})
    threat_stats = defaultdict(lambda: {"count": 0, "risk_sum": 0.0, "prob_sum": 0.0})
    source_summary = defaultdict(lambda: {"cumulative_risk": 0, "count": 0, "threats": Counter()})
    target_summary = defaultdict(lambda: {"count": 0, "max_risk": 0, "port": 0})

    for idx, p in enumerate(packets):
        heuristic_score = 0
        reasons = []
        threat_votes = Counter()

        src_ip = p.get("source_ip")
        dst_ip = p.get("destination_ip")
        port = int(p.get("destination_port") or 0)
        size = int(p.get("packet_size") or 0)
        proto = str(p.get("protocol") or "").upper()
        source_count = src_counts.get(src_ip, 0)
        fanout = len(dst_port_fanout.get(src_ip, ()))
        label = str(p.get("classification") or "").lower()

        if label == "malicious":
            heuristic_score += 55
            reasons.append("Telemetry is already labelled Malicious")
            threat_votes["Elevated Behavioral Risk"] += 2
        elif label == "suspicious":
            heuristic_score += 30
            reasons.append("Telemetry is already labelled Suspicious")
            threat_votes["Elevated Behavioral Risk"] += 1

        if port in SENSITIVE_PORTS:
            heuristic_score += 15
            reasons.append("Traffic targets a commonly attacked or administrative port")
            threat_votes["Brute Force / Admin Access"] += 3

        if source_count >= high_activity_threshold:
            heuristic_score += 15
            reasons.append("Source IP has unusually high activity in this sample")
            threat_votes["DDoS / Volumetric Flood"] += 3

        if fanout >= 12:
            heuristic_score += 12
            reasons.append(f"Source IP probed {fanout} distinct destination ports")
            threat_votes["Port Scan / Reconnaissance"] += 3

        if size > 50000 or (size > 1400 and p.get("direction") == "Outgoing"):
            heuristic_score += 10
            reasons.append("Unusually large or outbound data payload size")
            threat_votes["Data Exfiltration / Large Payload"] += 2

        if proto in {"UNKNOWN", "NULL", ""}:
            heuristic_score += 10
            reasons.append("Unknown or missing protocol")
            threat_votes["Protocol Anomaly / Covert Channel"] += 3

        heuristic_score = min(100, heuristic_score)
        ml_prob = ml_probs[idx] if ml_probs is not None else float(heuristic_score)

        if ml_probs is not None:
            combined_score = min(100, round(0.65 * heuristic_score + 0.35 * ml_prob))
            flow_prob = round(min(99.5, 0.55 * ml_prob + 0.45 * heuristic_score), 1)
            if ml_prob >= 50.0:
                reasons.append(f"ML classifier predicts {ml_prob:.1f}% intrusion probability")
        else:
            combined_score = heuristic_score
            flow_prob = round(float(heuristic_score), 1)

        level = "High" if combined_score >= 60 else ("Medium" if combined_score >= 30 else "Low")
        risk_distribution[level] += 1
        scored_by_id[p.get("id")] = combined_score

        predicted_threat = threat_votes.most_common(1)[0][0] if threat_votes else "Elevated Behavioral Risk"

        if combined_score >= 20 or label in {"suspicious", "malicious"}:
            threat_stats[predicted_threat]["count"] += 1
            threat_stats[predicted_threat]["risk_sum"] += combined_score
            threat_stats[predicted_threat]["prob_sum"] += flow_prob

            source_summary[src_ip]["cumulative_risk"] += combined_score
            source_summary[src_ip]["count"] += 1
            source_summary[src_ip]["threats"][predicted_threat] += 1

            target_key = f"{dst_ip}:{port}"
            target_summary[target_key]["count"] += 1
            target_summary[target_key]["max_risk"] = max(target_summary[target_key]["max_risk"], combined_score)
            target_summary[target_key]["destination_ip"] = dst_ip
            target_summary[target_key]["destination_port"] = port

            scored.append({
                "timestamp": str(p.get("timestamp") or ""),
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "protocol": p.get("protocol"),
                "destination_port": port,
                "risk_score": combined_score,
                "risk_level": level,
                "attack_probability": flow_prob,
                "predicted_threat": predicted_threat,
                "reasons": reasons or ["Combined behavioral indicators"]
            })

    scored.sort(key=lambda x: (x["risk_score"], x["attack_probability"]), reverse=True)

    avg = round(sum(scored_by_id.values()) / len(packets), 1)
    overall_prob = round(
        sum(x["attack_probability"] for x in scored) / len(packets), 1
    ) if scored else 0.0
    high = risk_distribution["High"]
    medium = risk_distribution["Medium"]
    low = risk_distribution["Low"]

    threat = "High" if avg >= 35 or high >= 5 else ("Medium" if avg >= 15 or medium >= 10 else "Low")

    predicted_threats = []
    attack_probability_breakdown = []
    total_elevated = max(1, len(scored))
    for t_name, stats in sorted(threat_stats.items(), key=lambda kv: kv[1]["count"], reverse=True):
        cnt = stats["count"]
        avg_r = round(stats["risk_sum"] / cnt, 1)
        avg_p = round(stats["prob_sum"] / cnt, 1)
        share_pct = round((cnt / total_elevated) * 100.0, 1)
        sev = "High" if avg_r >= 60 else ("Medium" if avg_r >= 30 else "Low")
        predicted_threats.append({
            "threat_type": t_name,
            "count": cnt,
            "avg_risk_score": avg_r,
            "avg_attack_probability": avg_p,
            "severity": sev,
            "recommended_action": THREAT_MITIGATIONS.get(t_name, "Investigate flagged flows."),
        })
        attack_probability_breakdown.append({
            "threat_type": t_name,
            "probability": avg_p,
            "share_percent": share_pct,
            "count": cnt,
        })

    top_sources = [
        {
            "source_ip": ip,
            "cumulative_risk": info["cumulative_risk"],
            "avg_risk": round(info["cumulative_risk"] / info["count"], 1),
            "event_count": info["count"],
            "primary_threat": info["threats"].most_common(1)[0][0] if info["threats"] else "Unknown",
        }
        for ip, info in sorted(source_summary.items(), key=lambda kv: kv[1]["cumulative_risk"], reverse=True)[:5]
    ]

    top_targets = [
        {
            "destination_ip": info["destination_ip"],
            "destination_port": info["destination_port"],
            "event_count": info["count"],
            "max_risk": info["max_risk"],
        }
        for _, info in sorted(target_summary.items(), key=lambda kv: (kv[1]["count"], kv[1]["max_risk"]), reverse=True)[:5]
    ]

    forecast = _build_forecast(packets, scored_by_id)
    parsed_times = [dt for dt in (_parse_time(p.get("timestamp")) for p in packets) if dt is not None]
    window_start = min(parsed_times).strftime("%Y-%m-%d %H:%M:%S") if parsed_times else ""
    window_end = max(parsed_times).strftime("%Y-%m-%d %H:%M:%S") if parsed_times else ""
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return {
        "total_analyzed": len(packets),
        "generated_at": generated_at,
        "telemetry_window": {"start": window_start, "end": window_end},
        "average_risk": avg,
        "high_risk_count": high,
        "medium_risk_count": medium,
        "low_risk_count": low,
        "threat_level": threat,
        "attack_probability": overall_prob,
        "model": model_desc,
        "risk_distribution": dict(risk_distribution),
        "predicted_threats": predicted_threats,
        "attack_probability_breakdown": attack_probability_breakdown,
        "forecast": forecast,
        "top_sources": top_sources,
        "top_targets": top_targets,
        "predictions": scored[:100],
        "message": f"{model_desc} — combines supervised intrusion probability with behavioral risk rules and chronological trend forecasting."
    }
