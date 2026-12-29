import json
import os
import pickle
import tempfile
from collections import Counter
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import KFold, StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
CICIDS_PATH = os.path.join(BASE_DIR, "datasets", "cicids2017_sample.csv")
UNSW_PATH = os.path.join(BASE_DIR, "datasets", "unsw_nb15_sample.csv")
MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "trained_models")
MODEL_ARTIFACT_PATH = os.path.join(MODEL_DIR, "ai_detection_bundle.pkl")
_TMP_MODEL_DIR = os.path.join(tempfile.gettempdir(), "trained_models")
_TMP_MODEL_ARTIFACT_PATH = os.path.join(_TMP_MODEL_DIR, "ai_detection_bundle.pkl")


def _get_writable_model_path() -> tuple:
    if os.environ.get("VERCEL"):
        return _TMP_MODEL_DIR, _TMP_MODEL_ARTIFACT_PATH
    parent = os.path.dirname(MODEL_DIR)
    if os.access(parent, os.W_OK):
        return MODEL_DIR, MODEL_ARTIFACT_PATH
    return _TMP_MODEL_DIR, _TMP_MODEL_ARTIFACT_PATH

UNIFIED_FEATURES = [
    "destination_port",
    "duration_ms",
    "fwd_packets",
    "bwd_packets",
    "fwd_bytes",
    "bwd_bytes",
    "bytes_per_sec",
    "packets_per_sec",
    "is_tcp",
    "is_udp",
    "is_sensitive_port",
]

SENSITIVE_PORTS = {21, 22, 23, 445, 3389, 4444, 5555}

CLASS_FAMILY_MAP = {
    "benign": "Benign",
    "normal": "Benign",
    "portscan": "Reconnaissance / PortScan",
    "reconnaissance": "Reconnaissance / PortScan",
    "dos hulk": "DoS / DDoS",
    "ddos": "DoS / DDoS",
    "dos": "DoS / DDoS",
    "ssh-patator": "Brute Force",
    "ftp-patator": "Brute Force",
    "exploits": "Exploits / Backdoors",
    "backdoors": "Exploits / Backdoors",
    "bot": "Botnet / Fuzzers",
    "fuzzers": "Botnet / Fuzzers",
}


def _map_attack_family(raw_label: str) -> str:
    clean = str(raw_label or "Unknown").strip()
    return CLASS_FAMILY_MAP.get(clean.lower(), clean)


def load_unified_dataset(dataset_name: str = "combined") -> List[dict]:
    """
    Loads CICIDS2017, UNSW-NB15, or both into a unified behavioral + ML feature schema.
    """
    key = (dataset_name or "combined").strip().lower()
    if key not in {"cicids2017", "unsw-nb15", "combined"}:
        raise ValueError("dataset_name must be 'cicids2017', 'unsw-nb15', or 'combined'")

    records: List[dict] = []

    if key in {"cicids2017", "combined"} and os.path.exists(CICIDS_PATH):
        df = pd.read_csv(CICIDS_PATH)
        for idx, row in df.iterrows():
            dport = int(row.get("Destination Port") or 0)
            dur_ms = float(row.get("Flow Duration") or 0) / 1000.0
            fwd_pkts = float(row.get("Total Fwd Packets") or 0)
            bwd_pkts = float(row.get("Total Backward Packets") or 0)
            fwd_bytes = float(row.get("Total Length of Fwd Packets") or 0)
            bwd_bytes = float(row.get("Total Length of Bwd Packets") or 0)
            bps = float(row.get("Flow Bytes/s") or 0)
            pps = float(row.get("Flow Packets/s") or 0)
            raw_label = str(row.get("Label") or "BENIGN").strip()
            is_attack = 0 if raw_label.upper() == "BENIGN" else 1
            proto = "UDP" if dport == 53 else "TCP"

            records.append({
                "source_dataset": "CICIDS2017",
                "record_ref": f"CICIDS-{idx + 1}",
                "source_ip": "192.168.1.105",
                "destination_ip": "205.174.165.73",
                "protocol": proto,
                "state": "EST" if bwd_pkts > 0 else "SYN_ONLY",
                "service": "dns" if dport == 53 else "http" if dport in (80, 8080) else "ssl" if dport == 443 else "ssh" if dport == 22 else "ftp" if dport == 21 else "-",
                "destination_port": float(dport),
                "duration_ms": round(dur_ms, 3),
                "fwd_packets": fwd_pkts,
                "bwd_packets": bwd_pkts,
                "fwd_bytes": fwd_bytes,
                "bwd_bytes": bwd_bytes,
                "bytes_per_sec": round(bps, 2),
                "packets_per_sec": round(pps, 2),
                "is_tcp": 1.0 if proto == "TCP" else 0.0,
                "is_udp": 1.0 if proto == "UDP" else 0.0,
                "is_sensitive_port": 1.0 if dport in SENSITIVE_PORTS else 0.0,
                "raw_label": raw_label,
                "attack_family": _map_attack_family(raw_label),
                "is_attack": is_attack,
                "sttl": 64,
                "dttl": 64 if bwd_pkts > 0 else 0,
            })

    if key in {"unsw-nb15", "combined"} and os.path.exists(UNSW_PATH):
        df = pd.read_csv(UNSW_PATH)
        for idx, row in df.iterrows():
            dport = int(row.get("dsport") or 0)
            dur_sec = max(float(row.get("dur") or 0.0001), 0.0001)
            dur_ms = dur_sec * 1000.0
            sbytes = float(row.get("sbytes") or 0)
            dbytes = float(row.get("dbytes") or 0)
            proto = str(row.get("proto") or "tcp").upper()
            state = str(row.get("state") or "FIN").upper()
            service = str(row.get("service") or "-")
            fwd_pkts = max(1.0, round(sbytes / 256.0))
            bwd_pkts = 0.0 if dbytes == 0 else max(1.0, round(dbytes / 256.0))
            bps = (sbytes + dbytes) / dur_sec
            pps = (fwd_pkts + bwd_pkts) / dur_sec
            raw_label = str(row.get("attack_cat") or "Normal").strip()
            is_attack = int(row.get("label") or 0)

            records.append({
                "source_dataset": "UNSW-NB15",
                "record_ref": f"UNSW-{idx + 1}",
                "source_ip": str(row.get("srcip") or "0.0.0.0"),
                "destination_ip": str(row.get("dstip") or "0.0.0.0"),
                "protocol": proto,
                "state": state,
                "service": service,
                "destination_port": float(dport),
                "duration_ms": round(dur_ms, 3),
                "fwd_packets": fwd_pkts,
                "bwd_packets": bwd_pkts,
                "fwd_bytes": sbytes,
                "bwd_bytes": dbytes,
                "bytes_per_sec": round(bps, 2),
                "packets_per_sec": round(pps, 2),
                "is_tcp": 1.0 if proto == "TCP" else 0.0,
                "is_udp": 1.0 if proto == "UDP" else 0.0,
                "is_sensitive_port": 1.0 if dport in SENSITIVE_PORTS else 0.0,
                "raw_label": raw_label,
                "attack_family": _map_attack_family(raw_label),
                "is_attack": is_attack,
                "sttl": int(row.get("sttl") or 64),
                "dttl": int(row.get("dttl") or 0),
            })

    return records


def _records_to_matrix(records: List[dict]) -> np.ndarray:
    return np.array([[float(r.get(f, 0.0)) for f in UNIFIED_FEATURES] for r in records], dtype=float)


def _build_estimator(algorithm: str):
    alg = (algorithm or "random_forest").strip().lower()
    if alg == "gradient_boosting":
        return "Gradient Boosting", GradientBoostingClassifier(n_estimators=80, max_depth=3, random_state=42)
    if alg == "extra_trees":
        return "Extra Trees", ExtraTreesClassifier(n_estimators=100, random_state=42, class_weight="balanced")
    if alg == "logistic_regression":
        return "Logistic Regression", make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=1000, random_state=42, class_weight="balanced")
        )
    return "Random Forest", RandomForestClassifier(
        n_estimators=100, max_depth=8, random_state=42, class_weight="balanced"
    )


def analyze_behavior(record: dict) -> dict:
    """
    Behavioral analysis on flow attributes (volumetric burst, asymmetric response,
    sensitive service targeting, connection state, TTL anomaly).
    """
    signals = []
    score = 0

    pps = float(record.get("packets_per_sec") or 0)
    bps = float(record.get("bytes_per_sec") or 0)
    fwd_pkts = float(record.get("fwd_packets") or 0)
    bwd_pkts = float(record.get("bwd_packets") or 0)
    fwd_bytes = float(record.get("fwd_bytes") or 0)
    dport = int(record.get("destination_port") or 0)
    state = str(record.get("state") or "").upper()
    sttl = int(record.get("sttl") or 64)
    dttl = int(record.get("dttl") or 64)

    if pps >= 1500 or bps >= 250000:
        signals.append("High-velocity burst / volumetric flood behavior")
        score += 35
    if fwd_pkts >= 2 and bwd_pkts == 0:
        signals.append("Unidirectional / unanswered probe (zero backward packets)")
        score += 25
    if dport in SENSITIVE_PORTS:
        signals.append(f"Targets sensitive service/admin port {dport}")
        score += 25
    if state in {"INT", "SYN_ONLY"}:
        signals.append(f"Incomplete/interrupt connection state ({state})")
        score += 20
    if sttl >= 250 or (dttl == 0 and fwd_bytes > 0):
        signals.append("Anomalous TTL profile (spoofed or dropped response)")
        score += 15
    if fwd_bytes >= 30000:
        signals.append("Large forward payload transfer")
        score += 20

    score = min(100, score)
    behavior_status = "Malicious Behavior" if score >= 55 else ("Suspicious Behavior" if score >= 25 else "Normal Behavior")
    return {
        "behavior_score": score,
        "behavior_status": behavior_status,
        "signals": signals or ["Standard bidirectional baseline flow"],
    }


def train_ai_detection_model(
    dataset_name: str = "combined",
    algorithm: str = "random_forest",
    cv_folds: int = 4,
    trained_by: str = "System",
) -> dict:
    """
    Trains binary (Attack vs Benign) and multi-class (Attack Family) ML classifiers
    on CICIDS2017, UNSW-NB15, or Combined datasets, evaluates CV metrics, and persists bundle.
    """
    records = load_unified_dataset(dataset_name)
    if len(records) < 6:
        raise ValueError("Insufficient records to train AI Detection model")

    X = _records_to_matrix(records)
    y_bin = np.array([int(r["is_attack"]) for r in records])
    y_fam = np.array([str(r["attack_family"]) for r in records])

    alg_label, bin_clf = _build_estimator(algorithm)
    _, fam_clf = _build_estimator(algorithm)

    pos = int(y_bin.sum())
    neg = int(len(y_bin) - pos)
    n_splits = max(2, min(int(cv_folds), pos, neg)) if (pos >= 2 and neg >= 2) else 2

    if pos >= 2 and neg >= 2:
        cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
        y_pred_cv = cross_val_predict(bin_clf, X, y_bin, cv=cv)
    else:
        cv = KFold(n_splits=min(3, len(records)), shuffle=True, random_state=42)
        y_pred_cv = cross_val_predict(bin_clf, X, y_bin, cv=cv)

    acc = round(float(accuracy_score(y_bin, y_pred_cv)) * 100.0, 1)
    prec = round(float(precision_score(y_bin, y_pred_cv, zero_division=0)) * 100.0, 1)
    rec = round(float(recall_score(y_bin, y_pred_cv, zero_division=0)) * 100.0, 1)
    f1 = round(float(f1_score(y_bin, y_pred_cv, zero_division=0)) * 100.0, 1)

    # Fit final production estimators on full benchmark dataset
    bin_clf.fit(X, y_bin)
    fam_clf.fit(X, y_fam)

    # Feature importances (supports tree ensembles & linear coefficients)
    if hasattr(bin_clf, "feature_importances_"):
        raw_imp = bin_clf.feature_importances_
    elif hasattr(bin_clf, "named_steps"):
        step = list(bin_clf.named_steps.values())[-1]
        raw_imp = np.abs(step.coef_[0]) if hasattr(step, "coef_") else np.ones(len(UNIFIED_FEATURES))
    else:
        raw_imp = np.ones(len(UNIFIED_FEATURES))

    total_imp = float(np.sum(raw_imp)) or 1.0
    feature_importance = sorted(
        [
            {"feature": name, "importance_pct": round(float(val) / total_imp * 100.0, 1)}
            for name, val in zip(UNIFIED_FEATURES, raw_imp)
        ],
        key=lambda x: x["importance_pct"],
        reverse=True,
    )

    class_counts = dict(Counter(y_fam.tolist()))

    save_dir, save_path = _get_writable_model_path()
    os.makedirs(save_dir, exist_ok=True)
    bundle = {
        "dataset_name": dataset_name,
        "algorithm": alg_label,
        "algorithm_key": algorithm,
        "samples_count": len(records),
        "metrics": {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
        },
        "classes": class_counts,
        "feature_importance": feature_importance,
        "binary_model": bin_clf,
        "family_model": fam_clf,
        "trained_by": trained_by,
    }
    with open(save_path, "wb") as f:
        pickle.dump(bundle, f)

    return bundle


def load_or_train_bundle(dataset_name: str = "combined", algorithm: str = "random_forest") -> dict:
    for candidate in (_TMP_MODEL_ARTIFACT_PATH, MODEL_ARTIFACT_PATH):
        if os.path.exists(candidate):
            try:
                with open(candidate, "rb") as f:
                    bundle = pickle.load(f)
                if "binary_model" in bundle and "family_model" in bundle:
                    return bundle
            except Exception:
                pass
    return train_ai_detection_model(dataset_name=dataset_name, algorithm=algorithm, trained_by="Auto-Bootstrap")


def classify_dataset_flows(dataset_name: str = "combined", bundle: Optional[dict] = None) -> dict:
    """
    Runs Attack Classification and Behavioral Analysis over CICIDS2017 / UNSW-NB15 records.
    """
    bundle = bundle or load_or_train_bundle()
    records = load_unified_dataset(dataset_name)
    X = _records_to_matrix(records)

    bin_clf = bundle["binary_model"]
    fam_clf = bundle["family_model"]

    bin_preds = bin_clf.predict(X)
    bin_probs = bin_clf.predict_proba(X)
    fam_preds = fam_clf.predict(X)
    fam_probs = fam_clf.predict_proba(X)
    fam_classes = list(fam_clf.classes_)

    classified = []
    family_summary = Counter()
    behavior_summary = Counter()
    matches = 0

    for idx, rec in enumerate(records):
        attack_prob = round(float(bin_probs[idx][1]) * 100.0, 1) if bin_probs.shape[1] > 1 else 0.0
        pred_is_attack = int(bin_preds[idx])
        pred_family = str(fam_preds[idx])
        fam_idx = fam_classes.index(pred_family) if pred_family in fam_classes else 0
        fam_conf = round(float(fam_probs[idx][fam_idx]) * 100.0, 1)

        if pred_is_attack == rec["is_attack"]:
            matches += 1

        behavior = analyze_behavior(rec)
        family_summary[pred_family] += 1
        behavior_summary[behavior["behavior_status"]] += 1

        classified.append({
            "record_ref": rec["record_ref"],
            "source_dataset": rec["source_dataset"],
            "source_ip": rec["source_ip"],
            "destination_ip": rec["destination_ip"],
            "protocol": rec["protocol"],
            "destination_port": int(rec["destination_port"]),
            "true_label": rec["raw_label"],
            "true_family": rec["attack_family"],
            "predicted_family": pred_family,
            "verdict": "Attack" if pred_is_attack == 1 else "Benign",
            "attack_probability": attack_prob,
            "family_confidence": fam_conf,
            "behavior_status": behavior["behavior_status"],
            "behavior_score": behavior["behavior_score"],
            "behavior_signals": behavior["signals"],
        })

    return {
        "total_records": len(classified),
        "binary_match_rate": round((matches / max(1, len(classified))) * 100.0, 1),
        "family_distribution": dict(family_summary),
        "behavior_distribution": dict(behavior_summary),
        "records": classified,
    }


def run_prediction_workflow(flow_input: dict, bundle: Optional[dict] = None) -> dict:
    """
    Executes the 4-stage AI Detection Prediction Workflow on a custom or dataset flow:
      Stage 1: Feature Extraction
      Stage 2: Behavioral Analysis
      Stage 3: ML Attack Classification
      Stage 4: Verdict & Mitigation Guidance
    """
    bundle = bundle or load_or_train_bundle()
    dport = int(flow_input.get("destination_port") or 80)
    proto = str(flow_input.get("protocol") or "TCP").upper()
    dur_ms = float(flow_input.get("duration_ms") or 10.0)
    fwd_pkts = float(flow_input.get("fwd_packets") or 1)
    bwd_pkts = float(flow_input.get("bwd_packets") or 0)
    fwd_bytes = float(flow_input.get("fwd_bytes") or 128)
    bwd_bytes = float(flow_input.get("bwd_bytes") or 0)
    bps = float(flow_input.get("bytes_per_sec") or ((fwd_bytes + bwd_bytes) / max(dur_ms / 1000.0, 0.0001)))
    pps = float(flow_input.get("packets_per_sec") or ((fwd_pkts + bwd_pkts) / max(dur_ms / 1000.0, 0.0001)))

    normalized = {
        "destination_port": float(dport),
        "duration_ms": dur_ms,
        "fwd_packets": fwd_pkts,
        "bwd_packets": bwd_pkts,
        "fwd_bytes": fwd_bytes,
        "bwd_bytes": bwd_bytes,
        "bytes_per_sec": bps,
        "packets_per_sec": pps,
        "is_tcp": 1.0 if proto == "TCP" else 0.0,
        "is_udp": 1.0 if proto == "UDP" else 0.0,
        "is_sensitive_port": 1.0 if dport in SENSITIVE_PORTS else 0.0,
        "state": flow_input.get("state") or ("EST" if bwd_pkts > 0 else "INT"),
        "sttl": int(flow_input.get("sttl") or 64),
        "dttl": int(flow_input.get("dttl") or (64 if bwd_pkts > 0 else 0)),
    }

    behavior = analyze_behavior(normalized)
    X = _records_to_matrix([normalized])

    bin_clf = bundle["binary_model"]
    fam_clf = bundle["family_model"]
    bin_prob = bin_clf.predict_proba(X)[0]
    attack_prob = round(float(bin_prob[1]) * 100.0, 1) if len(bin_prob) > 1 else 0.0
    pred_family = str(fam_clf.predict(X)[0])
    fam_probs = fam_clf.predict_proba(X)[0]
    fam_classes = list(fam_clf.classes_)
    fam_conf = round(float(fam_probs[fam_classes.index(pred_family)]) * 100.0, 1) if pred_family in fam_classes else attack_prob

    # Combined AI verdict (ML probability + behavioral score)
    combined_risk = round(0.60 * attack_prob + 0.40 * behavior["behavior_score"], 1)
    is_attack = attack_prob >= 50.0 or behavior["behavior_score"] >= 55
    verdict = "Attack Detected" if is_attack else "Benign Traffic"
    if not is_attack and pred_family == "Benign":
        predicted_class = "Benign"
    elif is_attack and pred_family == "Benign":
        predicted_class = "Suspicious Anomaly"
    else:
        predicted_class = pred_family

    mitigation = (
        "Block source IP, create P1/P2 SOC incident, and inspect targeted service logs."
        if combined_risk >= 70
        else "Flag flow for analyst triage and monitor source behavior."
        if combined_risk >= 40
        else "Allow traffic under normal baseline monitoring."
    )

    stages = [
        {
            "stage": "1. Feature Extraction",
            "status": "Completed",
            "detail": f"Extracted {len(UNIFIED_FEATURES)} normalized flow features (Port {dport}, {proto}, {round(bps, 1)} B/s, {round(pps, 1)} pkt/s).",
        },
        {
            "stage": "2. Behavioral Analysis",
            "status": behavior["behavior_status"],
            "detail": "; ".join(behavior["signals"]),
        },
        {
            "stage": "3. ML Attack Classification",
            "status": predicted_class,
            "detail": f"{bundle['algorithm']} trained on {bundle['dataset_name']} -> Attack Probability: {attack_prob}% (Class Confidence: {fam_conf}%).",
        },
        {
            "stage": "4. Decision & Mitigation",
            "status": verdict,
            "detail": f"Combined AI Risk Score: {combined_risk}/100. {mitigation}",
        },
    ]

    return {
        "verdict": verdict,
        "predicted_class": predicted_class,
        "attack_probability": attack_prob,
        "family_confidence": fam_conf,
        "behavior_score": behavior["behavior_score"],
        "behavior_status": behavior["behavior_status"],
        "behavior_signals": behavior["signals"],
        "combined_risk_score": combined_risk,
        "mitigation": mitigation,
        "model_info": {
            "algorithm": bundle["algorithm"],
            "dataset": bundle["dataset_name"],
        },
        "stages": stages,
    }
