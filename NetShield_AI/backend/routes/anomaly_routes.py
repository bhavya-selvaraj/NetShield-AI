from collections import Counter
from datetime import datetime
from fastapi import APIRouter, Depends, Query
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import numpy as np

from backend.auth import get_current_user
from backend.database import get_db

router = APIRouter(prefix="/api/anomaly", tags=["Anomaly Detection"])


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


@router.get("/analysis")
def analyze_network_anomalies(
    limit: int = Query(1000, ge=10, le=10000),
    current_user: dict = Depends(get_current_user)
):
    """
    Analyze stored network flows using Isolation Forest plus transparent
    behavioral rules. This analyzes imported/recorded telemetry; it does not
    capture live packets from a network interface.
    """
    packets = _load_packets(limit)
    if not packets:
        return {
            "total_analyzed": 0, "anomaly_count": 0, "normal_count": 0,
            "suspicious_count": 0, "malicious_count": 0,
            "model": "Isolation Forest + behavioral rules",
            "message": "No network records found. Load a benchmark dataset or collect traffic first.",
            "anomalies": [], "patterns": []
        }

    src_counts = Counter(p.get("source_ip") for p in packets)
    protocol_values = sorted({str(p.get("protocol") or "UNKNOWN").upper() for p in packets})
    proto_index = {p: i for i, p in enumerate(protocol_values)}
    features = []
    for p in packets:
        proto = str(p.get("protocol") or "UNKNOWN").upper()
        features.append([
            float(p.get("packet_size") or 0),
            float(p.get("source_port") or 0),
            float(p.get("destination_port") or 0),
            float(src_counts[p.get("source_ip")]),
            float(p.get("direction") == "Incoming"),
            float(p.get("direction") == "Outgoing"),
            *[1.0 if proto == value else 0.0 for value in protocol_values]
        ])

    model_labels = [1] * len(packets)
    scores = [0.0] * len(packets)
    model_used = False
    if len(packets) >= 10:
        matrix = StandardScaler().fit_transform(np.asarray(features, dtype=float))
        model = IsolationForest(
            n_estimators=150, contamination=0.08, random_state=42
        )
        predictions = model.fit_predict(matrix)
        model_labels = [1 if value == -1 else 0 for value in predictions]
        scores = [-float(value) for value in model.score_samples(matrix)]
        model_used = True

    suspicious_ports = {21, 22, 23, 445, 3389, 4444, 5555}
    anomalies = []
    patterns = Counter()
    for index, packet in enumerate(packets):
        reasons = []
        dport = int(packet.get("destination_port") or 0)
        size = int(packet.get("packet_size") or 0)
        if dport in suspicious_ports:
            reasons.append("Connection to a commonly targeted or administrative port")
            patterns["Sensitive destination port"] += 1
        if src_counts[packet.get("source_ip")] >= max(10, int(len(packets) * 0.20)):
            reasons.append("Unusually high source-IP activity in this analysis window")
            patterns["High source activity"] += 1
        if size > 50000:
            reasons.append("Unusually large packet/flow size")
            patterns["Large packet/flow size"] += 1
        if packet.get("classification") in ("Suspicious", "Malicious"):
            reasons.append("Existing telemetry label: " + str(packet.get("classification")))
            patterns["Pre-labelled suspicious or malicious traffic"] += 1
        ml_anomaly = bool(model_labels[index])
        if ml_anomaly:
            reasons.append("Isolation Forest identified an outlier behavior")
            patterns["Machine-learning outlier"] += 1

        if packet.get("classification") == "Malicious":
            category = "Malicious"
        elif reasons:
            category = "Suspicious"
        else:
            category = "Normal"

        if category != "Normal":
            anomalies.append({
                "packet_id": packet["id"],
                "timestamp": str(packet.get("timestamp") or ""),
                "source_ip": packet.get("source_ip"),
                "destination_ip": packet.get("destination_ip"),
                "protocol": packet.get("protocol"),
                "destination_port": dport,
                "packet_size": size,
                "classification": category,
                "anomaly_score": round(scores[index], 4),
                "reasons": reasons
            })

    anomalies.sort(key=lambda item: (item["classification"] == "Malicious", item["anomaly_score"]), reverse=True)
    total = len(packets)
    malicious = sum(1 for p in anomalies if p["classification"] == "Malicious")
    suspicious = sum(1 for p in anomalies if p["classification"] == "Suspicious")
    return {
        "total_analyzed": total,
        "anomaly_count": len(anomalies),
        "normal_count": total - len(anomalies),
        "suspicious_count": suspicious,
        "malicious_count": malicious,
        "model": "Isolation Forest + behavioral rules" if model_used else "Behavioral rules (minimum 10 records required for Isolation Forest)",
        "patterns": [{"pattern": name, "count": count} for name, count in patterns.most_common()],
        "anomalies": anomalies[:200]
    }
