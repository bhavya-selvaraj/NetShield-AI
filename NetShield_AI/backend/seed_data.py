import random
from datetime import datetime, timedelta
from backend.database import get_db, init_db
from backend.auth import hash_password
from backend.services.audit_service import log_audit_event

def seed_database():
    """Initializes tables and seeds starter users, roles, teams, audit records, and packets."""
    init_db()
    
    with get_db() as conn:
        cur = conn.cursor()
        
        # Check if already seeded
        cur.execute("SELECT COUNT(*) FROM roles")
        if cur.fetchone()[0] > 0:
            print("[Database] Already seeded. Skipping.")
            return

        print("[Database] Seeding initial roles, users, teams, and network telemetry...")

        # 1. Insert Roles
        roles_data = [
            ("Administrator", "Manage users, roles, teams, and platform settings; view audit logs."),
            ("Team Lead / Supervisor", "View team activity and oversee assigned analysts; manage incidents."),
            ("Security Analyst", "Use security monitoring and investigation features assigned to them; inspect traffic.")
        ]
        cur.executemany("INSERT INTO roles (role_name, description) VALUES (?, ?)", roles_data)
        
        # Get role IDs
        cur.execute("SELECT id, role_name FROM roles")
        role_map = {row["role_name"]: row["id"] for row in cur.fetchall()}

        # 2. Insert Users
        users_data = [
            ("Alex Morgan (Admin)", "admin", "admin@soc.local", hash_password("Admin@123"), "Administrator"),
            ("Sarah Chen (Lead)", "lead_sarah", "sarah.lead@soc.local", hash_password("Lead@123"), "Team Lead / Supervisor"),
            ("John Doe (Analyst)", "analyst_john", "john.analyst@soc.local", hash_password("Analyst@123"), "Security Analyst"),
            ("Emma Watson (Analyst)", "analyst_emma", "emma.analyst@soc.local", hash_password("Analyst@123"), "Security Analyst"),
            ("Michael Brown (Analyst)", "analyst_mike", "mike.analyst@soc.local", hash_password("Analyst@123"), "Security Analyst")
        ]

        for name, username, email, pwd_hash, role_name in users_data:
            cur.execute("""
                INSERT INTO users (name, username, email, password_hash, status)
                VALUES (?, ?, ?, ?, 'active')
            """, (name, username, email, pwd_hash))
            user_id = cur.lastrowid
            
            # Map role
            cur.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", (user_id, role_map[role_name]))

        # 3. Insert Teams
        teams_data = [
            ("Network Monitoring Team", "24/7 packet inspection, protocol analysis, and perimeter bandwidth monitoring."),
            ("Incident Response Team", "SOC Tier-2 triage, attack mitigation, and active threat containment."),
            ("Threat Hunting Team", "Deep network behavior analysis, anomaly scoring, and APT detection.")
        ]
        cur.executemany("INSERT INTO teams (team_name, description) VALUES (?, ?)", teams_data)

        # Get team IDs
        cur.execute("SELECT id, team_name FROM teams")
        team_map = {row["team_name"]: row["id"] for row in cur.fetchall()}
        
        cur.execute("SELECT id, username FROM users")
        user_map = {row["username"]: row["id"] for row in cur.fetchall()}

        # Assign Members
        team_assignments = [
            (team_map["Network Monitoring Team"], user_map["lead_sarah"]),
            (team_map["Network Monitoring Team"], user_map["analyst_john"]),
            (team_map["Network Monitoring Team"], user_map["analyst_emma"]),
            (team_map["Incident Response Team"], user_map["analyst_john"]),
            (team_map["Incident Response Team"], user_map["analyst_mike"]),
            (team_map["Threat Hunting Team"], user_map["analyst_emma"])
        ]
        cur.executemany("INSERT INTO team_members (team_id, user_id) VALUES (?, ?)", team_assignments)

        # 4. Insert Seed Audit Logs
        audit_samples = [
            (user_map["admin"], "admin", "SYSTEM_BOOTSTRAP", "System", "1", "SUCCESS", "Initial SOC database initialized with RBAC schema.", "127.0.0.1"),
            (user_map["admin"], "admin", "USER_CREATE", "User", str(user_map["lead_sarah"]), "SUCCESS", "Created Team Lead account: sarah.lead@soc.local", "192.168.1.10"),
            (user_map["admin"], "admin", "USER_CREATE", "User", str(user_map["analyst_john"]), "SUCCESS", "Created Security Analyst account: john.analyst@soc.local", "192.168.1.10"),
            (user_map["admin"], "admin", "TEAM_CREATE", "Team", str(team_map["Network Monitoring Team"]), "SUCCESS", "Initialized Network Monitoring Team", "192.168.1.10"),
            (user_map["lead_sarah"], "lead_sarah", "LOGIN", "Auth", str(user_map["lead_sarah"]), "SUCCESS", "Team Lead Sarah logged into SOC dashboard.", "192.168.1.25"),
            (user_map["analyst_john"], "analyst_john", "LOGIN", "Auth", str(user_map["analyst_john"]), "SUCCESS", "Analyst John authenticated via JWT token.", "192.168.1.33")
        ]
        for actor_id, actor_name, action, target_type, target_id, status, details, ip in audit_samples:
            cur.execute("""
                INSERT INTO audit_logs (actor_user_id, actor_name, action, target_type, target_id, status, details, ip_address)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (actor_id, actor_name, action, target_type, target_id, status, details, ip))

        # 5. Insert Seed Network Packets (Tasks 1 & 2: TCP, UDP, HTTP, HTTPS, DNS, ICMP, ARP, UNKNOWN)
        protocols = ["TCP", "UDP", "HTTP", "HTTPS", "DNS", "ICMP", "ARP", "UNKNOWN"]
        proto_weights = [35, 25, 15, 12, 6, 4, 2, 1]
        
        src_ips = [
            "192.168.1.105", "192.168.1.110", "10.0.0.45", "10.0.0.98", 
            "172.16.0.15", "45.33.32.156", "185.220.101.5", "198.51.100.22"
        ]
        dst_ips = [
            "142.250.190.46", "1.1.1.1", "8.8.8.8", "192.168.1.1", 
            "10.0.0.1", "172.16.0.254", "204.79.197.200", "13.107.4.52"
        ]

        packets_to_insert = []
        base_time = datetime.now() - timedelta(hours=6)

        for i in range(1200):
            p_time = (base_time + timedelta(seconds=i * 18 + random.randint(0, 10))).strftime("%Y-%m-%d %H:%M:%S")
            proto = random.choices(protocols, weights=proto_weights, k=1)[0]
            
            src = random.choice(src_ips)
            dst = random.choice(dst_ips)
            
            # Port logic based on protocol
            if proto == "HTTP":
                s_port = random.randint(30000, 65000)
                d_port = 80
            elif proto == "HTTPS":
                s_port = random.randint(30000, 65000)
                d_port = 443
            elif proto == "DNS":
                s_port = random.randint(30000, 65000)
                d_port = 53
            elif proto == "TCP":
                s_port = random.randint(1024, 65535)
                d_port = random.choice([22, 80, 443, 8080, 3306, 21, 25])
            elif proto == "UDP":
                s_port = random.randint(1024, 65535)
                d_port = random.choice([53, 67, 123, 161, 514, 500])
            elif proto in ("ICMP", "ARP"):
                s_port = 0
                d_port = 0
            else: # UNKNOWN
                s_port = random.randint(40000, 65000)
                d_port = random.randint(40000, 65000)

            # Packet Size
            if proto == "ARP":
                p_size = 42
            elif proto == "ICMP":
                p_size = random.randint(64, 128)
            elif proto == "DNS":
                p_size = random.randint(70, 512)
            else:
                p_size = random.randint(128, 1518)

            # Direction
            if src.startswith("192.168.") or src.startswith("10.") or src.startswith("172.16."):
                direction = "Outgoing" if not (dst.startswith("192.168.") or dst.startswith("10.")) else "Internal"
            else:
                direction = "Incoming"

            # Classification
            if src in ["45.33.32.156", "185.220.101.5"]:
                classification = "Malicious" if random.random() < 0.8 else "Suspicious"
            elif proto == "UNKNOWN" or (proto == "TCP" and d_port == 22 and random.random() < 0.3):
                classification = "Suspicious"
            else:
                classification = "Normal" if random.random() < 0.95 else "Suspicious"

            info = f"{proto} packet from {src}:{s_port} -> {dst}:{d_port} ({p_size} bytes)"
            packets_to_insert.append((p_time, src, dst, s_port, d_port, proto, p_size, direction, classification, info))

        cur.executemany("""
            INSERT INTO packets (timestamp, source_ip, destination_ip, source_port, destination_port, protocol, packet_size, direction, classification, info)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, packets_to_insert)

        # 6. Insert Alerts (Exact match to ABCD Security Dashboard)
        now_dt = datetime.now()
        alerts_data = [
            (now_dt.strftime("%b %d, %Y 14:52:21"), "DDoS Attack", "192.168.1.105", "10.0.0.4", "Critical", "Blocked", "Open", "Volumetric distributed denial of service attack"),
            ((now_dt - timedelta(minutes=14)).strftime("%b %d, %Y 14:38:15"), "SQL Injection", "192.168.1.112", "10.0.0.8", "High", "Blocked", "Resolved", "Malicious SQL query parameters in web payload"),
            ((now_dt - timedelta(minutes=22)).strftime("%b %d, %Y 14:30:11"), "Port Scan", "192.168.1.130", "10.0.0.15", "Medium", "Flagged", "Investigating", "Sequential network port scan reconnaissance"),
            ((now_dt - timedelta(minutes=27)).strftime("%b %d, %Y 14:25:20"), "XSS Attack", "192.168.1.115", "10.0.0.12", "Medium", "Blocked", "Open", "Cross-site scripting vector intercepted"),
            ((now_dt - timedelta(minutes=44)).strftime("%b %d, %Y 14:08:04"), "Brute Force", "192.168.1.120", "10.0.0.20", "Low", "Logged", "Resolved", "Multiple failed authentication attempts detected")
        ]
        cur.executemany("""
            INSERT INTO alerts (timestamp, alert_type, source_ip, destination_ip, severity, action, status, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, alerts_data)

        print("[Database] Seed completed successfully with default users, roles, teams, packets, and alerts.")

if __name__ == "__main__":
    seed_database()
