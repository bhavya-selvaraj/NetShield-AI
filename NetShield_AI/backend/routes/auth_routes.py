from fastapi import APIRouter, HTTPException, Depends, Request, status
from backend.database import get_db
from backend.models import LoginRequest, RegisterRequest, LoginResponse, UserInfo, ChangePasswordRequest
from backend.auth import (
    verify_password,
    hash_password,
    create_access_token,
    get_current_user,
    revoke_token
)
from backend.services.audit_service import log_audit_event

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

@router.post("/register", response_model=LoginResponse, status_code=status.HTTP_201_CREATED)
def register(reg_req: RegisterRequest, request: Request):
    """
    Registers a new platform user account.
    Hashes password with Salted PBKDF2 HMAC-SHA256, assigns role,
    records registration audit event, and issues an authentication JWT session.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    clean_username = reg_req.username.strip().lower()
    clean_email = reg_req.email.strip().lower()

    with get_db() as conn:
        cur = conn.cursor()
        # Check duplicate username or email
        cur.execute("SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?", (clean_username, clean_email))
        if cur.fetchone():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An account with this username or email already exists. Please login instead."
            )

        # Resolve role
        target_role = reg_req.role.strip() if reg_req.role else "Security Analyst"
        cur.execute("SELECT id, role_name FROM roles WHERE role_name = ?", (target_role,))
        role_row = cur.fetchone()
        if not role_row:
            # Fallback to Security Analyst
            cur.execute("SELECT id, role_name FROM roles WHERE role_name = 'Security Analyst'")
            role_row = cur.fetchone()
        
        role_id = role_row["id"]
        role_name = role_row["role_name"]

        # Hash password securely
        pwd_hash = hash_password(reg_req.password)
        cur.execute("""
            INSERT INTO users (name, username, email, password_hash, status)
            VALUES (?, ?, ?, ?, 'active')
        """, (reg_req.name.strip(), clean_username, clean_email, pwd_hash))
        
        user_id = cur.lastrowid
        if not user_id:
            cur.execute("SELECT id FROM users WHERE LOWER(username) = ?", (clean_username,))
            row = cur.fetchone()
            user_id = row["id"] if isinstance(row, dict) or hasattr(row, "__getitem__") else row[0]

        # Map role
        cur.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", (user_id, role_id))

    log_audit_event(
        action="USER_SELF_REGISTERED",
        status="SUCCESS",
        actor_user_id=user_id,
        actor_name=clean_username,
        target_type="User",
        target_id=str(user_id),
        details=f"New user registered: {clean_username} ({clean_email}) as {role_name}",
        ip_address=client_ip
    )

    # Issue signed JWT token
    token = create_access_token(user_id, clean_username, clean_email, role_name)

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        user=UserInfo(
            id=user_id,
            name=reg_req.name.strip(),
            username=clean_username,
            email=clean_email,
            role=role_name,
            status="active"
        )
    )

@router.post("/login", response_model=LoginResponse)
def login(login_req: LoginRequest, request: Request):
    """
    Validates user credentials against database, issues signed JWT token,
    and logs the authentication attempt to audit records.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    identifier = login_req.username_or_email.strip().lower()

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT u.id, u.name, u.username, u.email, u.password_hash, u.status, r.role_name
            FROM users u
            LEFT JOIN user_roles ur ON ur.user_id = u.id
            LEFT JOIN roles r ON r.id = ur.role_id
            WHERE LOWER(u.username) = ? OR LOWER(u.email) = ?
        """, (identifier, identifier))
        user = cur.fetchone()

        if not user or not verify_password(login_req.password, user["password_hash"]):
            log_audit_event(
                action="LOGIN_FAILED",
                status="FAILURE",
                actor_user_id=user["id"] if user else None,
                actor_name=identifier,
                target_type="Auth",
                target_id=str(user["id"]) if user else "UNKNOWN",
                details=f"Failed login attempt for identifier: {identifier}",
                ip_address=client_ip
            )
            # Safe, non-revealing error message per student guide
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username/email or password"
            )

        if user["status"] != "active":
            log_audit_event(
                action="LOGIN_BLOCKED",
                status="FAILURE",
                actor_user_id=user["id"],
                actor_name=user["username"],
                target_type="Auth",
                target_id=str(user["id"]),
                details="Attempted login on deactivated account",
                ip_address=client_ip
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is deactivated. Contact platform Administrator."
            )

        role = user["role_name"] or "Security Analyst"
        token = create_access_token(user["id"], user["username"], user["email"], role)

        log_audit_event(
            action="LOGIN_SUCCESS",
            status="SUCCESS",
            actor_user_id=user["id"],
            actor_name=user["username"],
            target_type="Auth",
            target_id=str(user["id"]),
            details=f"User {user['username']} logged in successfully with role {role}",
            ip_address=client_ip
        )

        return LoginResponse(
            access_token=token,
            token_type="bearer",
            user=UserInfo(
                id=user["id"],
                name=user["name"],
                username=user["username"],
                email=user["email"],
                role=role,
                status=user["status"]
            )
        )

@router.post("/logout")
def logout(current_user: dict = Depends(get_current_user), request: Request = None):
    """
    Revokes the current JWT session token and records a logout audit event.
    """
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    jti = current_user.get("token_jti")
    if jti:
        revoke_token(jti)

    log_audit_event(
        action="LOGOUT",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Auth",
        target_id=str(current_user["id"]),
        details=f"User {current_user['username']} logged out. Token revoked.",
        ip_address=client_ip
    )
    return {"message": "Logged out successfully. Session invalidated."}

@router.get("/me")
def get_current_profile(current_user: dict = Depends(get_current_user)):
    """
    Returns authenticated user profile information and assigned teams.
    """
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT t.id, t.team_name, t.description
            FROM teams t
            JOIN team_members tm ON tm.team_id = t.id
            WHERE tm.user_id = ?
        """, (current_user["id"],))
        teams = [dict(row) for row in cur.fetchall()]

    return {
        "user": current_user,
        "teams": teams
    }

@router.post("/change-password")
def change_password(req: ChangePasswordRequest, current_user: dict = Depends(get_current_user), request: Request = None):
    """Allows user to change their password securely."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"
    user_id = current_user["id"]

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        if not row or not verify_password(req.current_password, row["password_hash"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password incorrect")

        new_hash = hash_password(req.new_password)
        cur.execute("UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (new_hash, user_id))

    log_audit_event(
        action="PASSWORD_CHANGE",
        status="SUCCESS",
        actor_user_id=user_id,
        actor_name=current_user["username"],
        target_type="User",
        target_id=str(user_id),
        details="User successfully changed password",
        ip_address=client_ip
    )
    return {"message": "Password updated successfully"}
