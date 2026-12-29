import uvicorn
import os
import sys

def main():
    print("=" * 75)
    print("   NETSHIELD AI - NETWORK INTRUSION DETECTION & PREDICTIVE MONITORING")
    print("   MODULE 1: RBAC USER MANAGEMENT | MILESTONE 1: NETWORK TELEMETRY")
    print("=" * 75)
    print("\n[+] Initializing Database & Telemetry Engine (SQLite)...")

    from backend.seed_data import seed_database
    seed_database()

    print("\n[+] Demo Credentials Provisioned:")
    print("    👑 Administrator:          admin         /  Admin@123")
    print("    ⭐ Team Lead / Supervisor: lead_sarah    /  Lead@123")
    print("    🛡️ Security Analyst:       analyst_john  /  Analyst@123")
    print("\n[+] NetShield AI Server starting on: http://127.0.0.1:8000")
    print("    - NetShield AI Dashboard:  http://127.0.0.1:8000/")
    print("    - Interactive API Swagger: http://127.0.0.1:8000/docs")
    print("=" * 75)
    print("\nPress Ctrl+C to stop the server.\n")

    uvicorn.run("backend.app:app", host="127.0.0.1", port=8000, reload=False)

if __name__ == "__main__":
    main()
