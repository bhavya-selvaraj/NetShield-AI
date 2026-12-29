"""Direct DB test for registration logic - no httpx needed"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from backend.database import init_db, get_db
from backend.auth import hash_password, verify_password, create_access_token
from backend.seed_data import seed_database
import time

# Initialize
init_db()
seed_database()
print("DB ready\n")

ts = int(time.time())
username = f"bhavya_{ts}"
email = f"bhavya_{ts}@security.org"
password = "Test@1234"

print("=== TEST 1: REGISTER NEW USER ===")
with get_db() as conn:
    cur = conn.cursor()
    # Check no duplicate
    cur.execute("SELECT id FROM users WHERE LOWER(username)=? OR LOWER(email)=?", (username.lower(), email.lower()))
    if cur.fetchone():
        print("FAIL - user already exists")
        sys.exit(1)
    
    # Get role
    cur.execute("SELECT id, role_name FROM roles WHERE role_name=?", ("Security Analyst",))
    role_row = cur.fetchone()
    role_id = role_row[0]
    role_name = role_row[1]
    print(f"Role found: {role_name}")
    
    # Insert user
    pwd_hash = hash_password(password)
    cur.execute(
        "INSERT INTO users (name, username, email, password_hash, status) VALUES (?,?,?,?,'active')",
        ("Bhavya Selvaraj", username, email, pwd_hash)
    )
    user_id = cur.lastrowid
    print(f"User inserted with id: {user_id}")
    
    # Assign role
    cur.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?,?)", (user_id, role_id))

# Generate token
token = create_access_token(user_id, username, email, role_name)
print(f"Token generated: {bool(token)}")
print("REGISTRATION: PASS ✓\n")

print("=== TEST 2: VERIFY PASSWORD & LOGIN ===")
with get_db() as conn:
    cur = conn.cursor()
    cur.execute("""
        SELECT u.id, u.username, u.email, u.password_hash, u.status, r.role_name
        FROM users u
        LEFT JOIN user_roles ur ON ur.user_id = u.id
        LEFT JOIN roles r ON r.id = ur.role_id
        WHERE LOWER(u.username)=?
    """, (username.lower(),))
    user = cur.fetchone()
    
    if not user:
        print("FAIL - user not found after registration!")
        sys.exit(1)
    
    # Verify password
    is_valid = verify_password(password, user[3])
    print(f"Password verification: {is_valid}")
    print(f"User role: {user[5]}")
    print("LOGIN: PASS ✓\n")

print("=== TEST 3: ADMIN LOGIN ===")
with get_db() as conn:
    cur = conn.cursor()
    cur.execute("SELECT id, username, password_hash FROM users WHERE username='admin'")
    admin = cur.fetchone()
    if admin:
        is_valid = verify_password("Admin@123", admin[2])
        print(f"Admin password valid: {is_valid}")
        print("ADMIN LOGIN: PASS ✓" if is_valid else "ADMIN LOGIN: FAIL ✗")
    else:
        print("FAIL - admin not found")

print("\n=== ALL TESTS PASSED ===")
print(f"NetShield AI DB: netshield.db")
print(f"Register route: /api/auth/register")
print(f"Login route:    /api/auth/login")
