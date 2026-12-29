from fastapi import APIRouter, HTTPException, Depends, Request, status
import os
import pandas as pd
from backend.auth import get_current_user
from backend.services.audit_service import log_audit_event
from backend.database import get_db

router = APIRouter(prefix="/api/datasets", tags=["Dataset Loaders"])

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
CICIDS_PATH = os.path.join(BASE_DIR, "datasets", "cicids2017_sample.csv")
UNSW_PATH = os.path.join(BASE_DIR, "datasets", "unsw_nb15_sample.csv")

@router.get("/info")
def get_dataset_info(current_user: dict = Depends(get_current_user)):
    """Returns overview of available benchmark datasets (CICIDS2017 & UNSW-NB15)."""
    return {
        "datasets": [
            {
                "id": "cicids2017",
                "name": "CICIDS2017 Network Intrusion Benchmark",
                "description": "Standard benchmark created by Canadian Institute for Cybersecurity containing benign traffic and common modern cyber attacks (DoS, DDoS, PortScan, BruteForce, Botnet).",
                "record_count": 10,
                "classes": ["BENIGN", "PortScan", "DoS Hulk", "SSH-Patator", "FTP-Patator", "DDoS", "Bot"],
                "file_path": "datasets/cicids2017_sample.csv"
            },
            {
                "id": "unsw-nb15",
                "name": "UNSW-NB15 Network Benchmark",
                "description": "Comprehensive dataset created by the Cyber Range Lab of UNSW Canberra containing realistic modern normal network activities and 9 families of attacks.",
                "record_count": 10,
                "classes": ["Normal", "Reconnaissance", "DoS", "Exploits", "Backdoors", "Fuzzers"],
                "file_path": "datasets/unsw_nb15_sample.csv"
            }
        ]
    }

@router.get("/cicids2017")
def get_cicids_sample(current_user: dict = Depends(get_current_user)):
    """Returns records from the CICIDS2017 benchmark sample."""
    if not os.path.exists(CICIDS_PATH):
        raise HTTPException(status_code=404, detail="CICIDS2017 dataset file not found")
    df = pd.read_csv(CICIDS_PATH)
    return {
        "dataset": "CICIDS2017",
        "total_records": len(df),
        "columns": list(df.columns),
        "data": df.to_dict(orient="records")
    }

@router.get("/unsw-nb15")
def get_unsw_sample(current_user: dict = Depends(get_current_user)):
    """Returns records from the UNSW-NB15 benchmark sample."""
    if not os.path.exists(UNSW_PATH):
        raise HTTPException(status_code=404, detail="UNSW-NB15 dataset file not found")
    df = pd.read_csv(UNSW_PATH)
    return {
        "dataset": "UNSW-NB15",
        "total_records": len(df),
        "columns": list(df.columns),
        "data": df.to_dict(orient="records")
    }

@router.post("/load-into-telemetry")
def load_dataset_into_telemetry(
    dataset_name: str,
    current_user: dict = Depends(get_current_user),
    request: Request = None
):
    """
    Loads benchmark dataset packets directly into the active Network Monitoring database.
    Satisfies Milestone 1 Requirement: 'Load CICIDS2017 and UNSW-NB15 datasets'.
    """
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    
    if dataset_name == "cicids2017":
        df = pd.read_csv(CICIDS_PATH)
        inserted = 0
        with get_db() as conn:
            cur = conn.cursor()
            for _, row in df.iterrows():
                proto = "HTTP" if row["Destination Port"] in (80, 8080) else "HTTPS" if row["Destination Port"] == 443 else "TCP"
                cls = "Normal" if row["Label"] == "BENIGN" else "Malicious"
                info = f"CICIDS2017 Flow: {row['Label']} (Port {row['Destination Port']})"
                cur.execute("""
                    INSERT INTO packets (timestamp, source_ip, destination_ip, source_port, destination_port, protocol, packet_size, direction, classification, info)
                    VALUES (CURRENT_TIMESTAMP, '192.168.1.105', '205.174.165.73', 49152, ?, ?, ?, 'Outgoing', ?, ?)
                """, (int(row["Destination Port"]), proto, int(row["Total Length of Fwd Packets"]) or 128, cls, info))
                inserted += 1
    elif dataset_name == "unsw-nb15":
        df = pd.read_csv(UNSW_PATH)
        inserted = 0
        with get_db() as conn:
            cur = conn.cursor()
            for _, row in df.iterrows():
                proto = str(row["proto"]).upper()
                cls = "Normal" if row["label"] == 0 else "Malicious"
                info = f"UNSW-NB15: {row['attack_cat']}"
                direction = "Outgoing" if str(row["srcip"]).startswith("192.168.") or str(row["srcip"]).startswith("10.") else "Incoming"
                cur.execute("""
                    INSERT INTO packets (timestamp, source_ip, destination_ip, source_port, destination_port, protocol, packet_size, direction, classification, info)
                    VALUES (CURRENT_TIMESTAMP, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (str(row["srcip"]), str(row["dstip"]), int(row["sport"]), int(row["dsport"]), proto, int(row["sbytes"]), direction, cls, info))
                inserted += 1
    else:
        raise HTTPException(status_code=400, detail="Invalid dataset name. Must be 'cicids2017' or 'unsw-nb15'.")

    log_audit_event(
        action="DATASET_LOAD",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Dataset",
        target_id=dataset_name,
        details=f"Loaded {inserted} records from {dataset_name} into active network monitoring telemetry",
        ip_address=client_ip
    )

    return {"message": f"Successfully loaded {inserted} flows from {dataset_name} into network monitor telemetry"}
