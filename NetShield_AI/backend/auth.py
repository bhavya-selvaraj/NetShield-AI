import os
import hmac
import hashlib
import base64
import json
import time
import secrets
from typing import Optional, Dict, Any, List
from fastapi import HTTPException, Security, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from backend.database import get_db

SECRET_KEY = os.environ.get("NIDS_SECRET_KEY", "soc-super-secret-key-cybersecurity-platform-2026")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_SECONDS = 3600 * 8  # 8 hours

security = HTTPBearer(auto_error=False)

def hash_password(password: str) -> str:
    """Hashes password using Salted PBKDF2 HMAC-SHA256 (100,000 rounds)."""
    salt = secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
    return f"pbkdf2:sha256:100000${salt}${key.hex()}"

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against the stored hash in constant time."""
    try:
        if not hashed_password.startswith("pbkdf2:sha256:"):
            return False
        parts = hashed_password.split("$")
        if len(parts) != 3:
            return False
        meta, salt, stored_hash = parts
        rounds = int(meta.split(":")[2])
        computed_key = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt.encode("utf-8"), rounds)
        return secrets.compare_digest(computed_key.hex(), stored_hash)
    except Exception:
        return False

def _b64_url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")

def _b64_url_decode(data: str) -> bytes:
    padding = "=" * (4 - len(data) % 4) if len(data) % 4 != 0 else ""
    return base64.urlsafe_b64decode((data + padding).encode("utf-8"))

def create_access_token(user_id: int, username: str, email: str, role: str) -> str:
    """Generates an RFC 7519 compliant HS256 signed JWT token."""
    header = {"alg": JWT_ALGORITHM, "typ": "JWT"}
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "username": username,
        "email": email,
        "role": role,
        "jti": secrets.token_hex(16),
        "iat": now,
        "exp": now + ACCESS_TOKEN_EXPIRE_SECONDS
    }
    
    header_enc = _b64_url_encode(json.dumps(header).encode("utf-8"))
    payload_enc = _b64_url_encode(json.dumps(payload).encode("utf-8"))
    signing_input = f"{header_enc}.{payload_enc}"
    
    signature = hmac.new(SECRET_KEY.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    sig_enc = _b64_url_encode(signature)
    
    return f"{signing_input}.{sig_enc}"

def decode_access_token(token: str) -> Dict[str, Any]:
    """Decodes, verifies signature, expiration, and checks token revocation."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token format")
        
        header_enc, payload_enc, sig_enc = parts
        signing_input = f"{header_enc}.{payload_enc}"
        
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
        actual_sig = _b64_url_decode(sig_enc)
        
        if not secrets.compare_digest(expected_sig, actual_sig):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Signature verification failed")
        
        payload_bytes = _b64_url_decode(payload_enc)
        payload = json.loads(payload_bytes.decode("utf-8"))
        
        # Check expiration
        now = int(time.time())
        if payload.get("exp", 0) < now:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired")
        
        # Check token revocation
        jti = payload.get("jti")
        if jti:
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("SELECT 1 FROM revoked_tokens WHERE token_jti = ?", (jti,))
                if cur.fetchone():
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked/logged out")
        
        return payload
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or malformed token")

def revoke_token(jti: str):
    """Adds token JTI to the revoked list to invalidate the session upon logout."""
    with get_db() as conn:
        conn.cursor().execute("INSERT OR IGNORE INTO revoked_tokens (token_jti) VALUES (?)", (jti,))

def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Security(security)) -> Dict[str, Any]:
    """Middleware dependency to authenticate user from Bearer Token and verify active status."""
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication token required")
    
    payload = decode_access_token(credentials.credentials)
    user_id = int(payload["sub"])
    
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, name, username, email, status FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account no longer exists")
        if user["status"] != "active":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is deactivated. Contact Administrator.")
        
        # Fetch current user role from DB
        cur.execute("""
            SELECT r.role_name 
            FROM roles r
            JOIN user_roles ur ON ur.role_id = r.id
            WHERE ur.user_id = ?
        """, (user_id,))
        role_row = cur.fetchone()
        role = role_row["role_name"] if role_row else payload.get("role", "Security Analyst")
    
    return {
        "id": user["id"],
        "name": user["name"],
        "username": user["username"],
        "email": user["email"],
        "status": user["status"],
        "role": role,
        "token_jti": payload.get("jti")
    }

def require_roles(allowed_roles: List[str]):
    """Role-Based Access Control (RBAC) dependency factory."""
    def role_checker(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: This action requires one of the following roles: {', '.join(allowed_roles)}. Your role is: {current_user['role']}."
            )
        return current_user
    return role_checker
