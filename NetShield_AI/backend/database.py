import os
import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from typing import Generator, Any

# Database Configuration
DB_TYPE = os.environ.get("DB_TYPE", "sqlite").lower()
DATABASE_URL = os.environ.get("DATABASE_URL", "")

# SQLite path (NetShield AI Platform Database; uses temp dir on read-only serverless hosts like Vercel)
_LOCAL_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "netshield.db")
if os.environ.get("VERCEL") or not os.access(os.path.dirname(_LOCAL_DB_PATH), os.W_OK):
    DB_PATH = os.path.join(tempfile.gettempdir(), "netshield.db")
    if os.path.exists(_LOCAL_DB_PATH) and not os.path.exists(DB_PATH):
        try:
            shutil.copy2(_LOCAL_DB_PATH, DB_PATH)
        except Exception:
            pass
else:
    DB_PATH = _LOCAL_DB_PATH

# Detect PostgreSQL
IS_POSTGRES = False
psycopg2 = None

if DB_TYPE in ("postgres", "postgresql") or DATABASE_URL.startswith("postgres"):
    try:
        import psycopg2
        import psycopg2.extras
        IS_POSTGRES = True
    except ImportError:
        print("[Database Warning] psycopg2 not installed. Run 'pip install psycopg2-binary'. Falling back to SQLite.")
        IS_POSTGRES = False

class PostgresCursorWrapper:
    """Wraps psycopg2 cursor to provide uniform API with SQLite (e.g. converting ? to %s)."""
    def __init__(self, cursor):
        self._cur = cursor

    def execute(self, query: str, params: Any = None):
        # Convert SQLite '?' placeholders to PostgreSQL '%s'
        pg_query = query.replace("?", "%s")
        # Convert AUTOINCREMENT to SERIAL/IDENTITY if found in DDL
        pg_query = pg_query.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
        if params is not None:
            return self._cur.execute(pg_query, params)
        return self._cur.execute(pg_query)

    def executemany(self, query: str, param_seq: Any):
        pg_query = query.replace("?", "%s")
        return self._cur.executemany(pg_query, param_seq)

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    @property
    def lastrowid(self):
        # PostgreSQL doesn't set lastrowid by default, fetch last inserted id if needed
        try:
            self._cur.execute("SELECT LASTVAL();")
            res = self._cur.fetchone()
            if isinstance(res, dict):
                return list(res.values())[0]
            return res[0]
        except Exception:
            return None

    @property
    def rowcount(self):
        return self._cur.rowcount

class PostgresConnectionWrapper:
    """Wraps psycopg2 connection with context management."""
    def __init__(self, conn):
        self._conn = conn

    def cursor(self):
        return PostgresCursorWrapper(self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor))

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()

@contextmanager
def get_db() -> Generator[Any, None, None]:
    """Yields a database connection (PostgreSQL if configured, SQLite otherwise)."""
    if IS_POSTGRES and psycopg2:
        pg_conn_str = DATABASE_URL or f"dbname={os.environ.get('POSTGRES_DB', 'nids_db')} user={os.environ.get('POSTGRES_USER', 'postgres')} password={os.environ.get('POSTGRES_PASSWORD', 'postgres')} host={os.environ.get('POSTGRES_HOST', 'localhost')} port={os.environ.get('POSTGRES_PORT', '5432')}"
        conn = psycopg2.connect(pg_conn_str)
        wrapper = PostgresConnectionWrapper(conn)
        try:
            yield wrapper
            wrapper.commit()
        except Exception:
            wrapper.rollback()
            raise
        finally:
            wrapper.close()
    else:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

def init_db():
    """Initializes the database schema if tables don't exist."""
    with get_db() as conn:
        cursor = conn.cursor()

        # Roles table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role_name TEXT UNIQUE NOT NULL,
            description TEXT
        );
        """)

        # Users table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            status TEXT DEFAULT 'active' CHECK(status IN ('active', 'deactivated')),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # User Roles mapping table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_roles (
            user_id INTEGER NOT NULL,
            role_id INTEGER NOT NULL,
            PRIMARY KEY (user_id, role_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
        );
        """)

        # Teams table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS teams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            team_name TEXT UNIQUE NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Team Members mapping table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS team_members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            team_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(team_id, user_id),
            FOREIGN KEY (team_id) REFERENCES teams(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)

        # Audit Logs table
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER,
            actor_name TEXT DEFAULT 'System',
            action TEXT NOT NULL,
            target_type TEXT,
            target_id TEXT,
            status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILURE')),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            details TEXT,
            ip_address TEXT DEFAULT '127.0.0.1',
            FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
        );
        """)

        # Revoked Tokens (for secure logout)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            token_jti TEXT PRIMARY KEY,
            revoked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Network Traffic Packets table (For Module 2 - Tasks 1 & 2)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            source_port INTEGER,
            destination_port INTEGER,
            protocol TEXT NOT NULL,
            packet_size INTEGER NOT NULL,
            direction TEXT NOT NULL CHECK(direction IN ('Incoming', 'Outgoing', 'Internal')),
            classification TEXT NOT NULL CHECK(classification IN ('Normal', 'Suspicious', 'Malicious')),
            info TEXT
        );
        """)

        # Security Alerts table (NIDS SOC Dashboard alerts)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP NOT NULL,
            alert_type TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low')),
            action TEXT NOT NULL CHECK(action IN ('Blocked', 'Flagged', 'Logged')),
            status TEXT DEFAULT 'Open' CHECK(status IN ('Open', 'Investigating', 'Resolved', 'Dismissed')),
            description TEXT,
            priority_score INTEGER DEFAULT 50,
            assigned_to TEXT,
            incident_notes TEXT,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Safely migrate existing alerts table if missing new incident columns
        for col_def in [
            ("priority_score", "INTEGER DEFAULT 50"),
            ("assigned_to", "TEXT"),
            ("incident_notes", "TEXT"),
            ("updated_at", "TIMESTAMP"),
        ]:
            try:
                cursor.execute(f"ALTER TABLE alerts ADD COLUMN {col_def[0]} {col_def[1]};")
            except Exception:
                pass

        # Security Notifications table (Alert Management Module)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
            channel TEXT DEFAULT 'SOC Dashboard',
            is_read INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
        );
        """)

        # Email Alert Settings table (singleton id=1)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS email_alert_settings (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            enabled INTEGER DEFAULT 1,
            smtp_host TEXT DEFAULT '',
            smtp_port INTEGER DEFAULT 587,
            smtp_user TEXT DEFAULT '',
            smtp_password TEXT DEFAULT '',
            from_email TEXT DEFAULT '',
            use_tls INTEGER DEFAULT 1,
            recipient_emails TEXT DEFAULT '',
            notify_assigned_analyst INTEGER DEFAULT 1,
            notify_admins_on_high INTEGER DEFAULT 1,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Email Notification Dispatch Logs
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS email_dispatch_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            recipient_email TEXT NOT NULL,
            subject TEXT NOT NULL,
            body_preview TEXT,
            delivery_status TEXT NOT NULL,
            error_message TEXT,
            sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL
        );
        """)

        # AI Detection Module - ML Model Training Runs
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS ai_model_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dataset_name TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            samples_count INTEGER NOT NULL,
            accuracy REAL NOT NULL,
            precision_score REAL NOT NULL,
            recall_score REAL NOT NULL,
            f1_score REAL NOT NULL,
            classes_json TEXT,
            feature_importance_json TEXT,
            trained_by TEXT DEFAULT 'System',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Indexes for fast querying & filtering
        try:
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_proto ON packets(protocol);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(source_ip);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON packets(destination_ip);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);")
        except Exception as e:
            print(f"[Database Note] Indexes initialization note: {e}")
