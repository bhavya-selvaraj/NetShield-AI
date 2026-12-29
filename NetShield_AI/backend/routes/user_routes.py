from fastapi import APIRouter, HTTPException, Depends, Request, status
from typing import List, Optional
from backend.database import get_db
from backend.models import UserCreate, UserUpdate
from backend.auth import hash_password, require_roles
from backend.services.audit_service import log_audit_event

router = APIRouter(prefix="/api/users", tags=["User Management"])

@router.get("/")
def list_users(
    status_filter: Optional[str] = None,
    current_user: dict = Depends(require_roles(["Administrator", "Team Lead / Supervisor"]))
):
    """Lists platform users with assigned roles and teams."""
    with get_db() as conn:
        cur = conn.cursor()
        query = """
            SELECT 
                u.id, u.name, u.username, u.email, u.status, u.created_at, u.updated_at,
                r.role_name as role,
                (SELECT COUNT(*) FROM team_members tm WHERE tm.user_id = u.id) as team_count
            FROM users u
            LEFT JOIN user_roles ur ON ur.user_id = u.id
            LEFT JOIN roles r ON r.id = ur.role_id
        """
        params = []
        if status_filter:
            query += " WHERE u.status = ?"
            params.append(status_filter)
        query += " ORDER BY u.created_at DESC"
        
        cur.execute(query, params)
        users = [dict(row) for row in cur.fetchall()]
        return {"users": users, "total": len(users)}

@router.post("/", status_code=status.HTTP_201_CREATED)
def create_user(
    user_in: UserCreate, 
    current_user: dict = Depends(require_roles(["Administrator"])),
    request: Request = None
):
    """Administrator-only: creates a new user account with hashed password and role assignment."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        # Check duplicate username or email
        cur.execute("SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?", 
                    (user_in.username.strip().lower(), user_in.email.strip().lower()))
        if cur.fetchone():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username or email already exists")

        # Check role exists
        cur.execute("SELECT id FROM roles WHERE role_name = ?", (user_in.role,))
        role_row = cur.fetchone()
        if not role_row:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Role '{user_in.role}' does not exist")
        role_id = role_row["id"]

        pwd_hash = hash_password(user_in.password)
        cur.execute("""
            INSERT INTO users (name, username, email, password_hash, status)
            VALUES (?, ?, ?, ?, 'active')
        """, (user_in.name.strip(), user_in.username.strip(), user_in.email.strip().lower(), pwd_hash))
        new_user_id = cur.lastrowid

        cur.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", (new_user_id, role_id))

    log_audit_event(
        action="USER_CREATED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="User",
        target_id=str(new_user_id),
        details=f"Admin created user: {user_in.username} ({user_in.email}) with role '{user_in.role}'",
        ip_address=client_ip
    )

    return {"message": "User created successfully", "user_id": new_user_id}

@router.put("/{user_id}")
def update_user(
    user_id: int,
    user_up: UserUpdate,
    current_user: dict = Depends(require_roles(["Administrator"])),
    request: Request = None
):
    """Administrator-only: updates user details, role assignment, or status."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, username, email, status FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

        updates = []
        params = []
        if user_up.name:
            updates.append("name = ?")
            params.append(user_up.name.strip())
        if user_up.email:
            updates.append("email = ?")
            params.append(user_up.email.strip().lower())
        if user_up.status:
            if user_up.status not in ("active", "deactivated"):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Status must be 'active' or 'deactivated'")
            updates.append("status = ?")
            params.append(user_up.status)

        if updates:
            updates.append("updated_at = CURRENT_TIMESTAMP")
            params.append(user_id)
            cur.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)

        # Update role if provided
        if user_up.role:
            cur.execute("SELECT id FROM roles WHERE role_name = ?", (user_up.role,))
            role_row = cur.fetchone()
            if not role_row:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Role '{user_up.role}' not found")
            role_id = role_row["id"]
            
            cur.execute("DELETE FROM user_roles WHERE user_id = ?", (user_id,))
            cur.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", (user_id, role_id))

    dump_data = user_up.model_dump(exclude_unset=True) if hasattr(user_up, "model_dump") else user_up.dict(exclude_unset=True)
    log_audit_event(
        action="USER_UPDATED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="User",
        target_id=str(user_id),
        details=f"Admin updated user {user['username']}: {dump_data}",
        ip_address=client_ip
    )

    return {"message": "User updated successfully"}

@router.patch("/{user_id}/toggle-status")
def toggle_user_status(
    user_id: int,
    current_user: dict = Depends(require_roles(["Administrator"])),
    request: Request = None
):
    """Administrator-only: quickly toggles user between 'active' and 'deactivated'."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    if user_id == current_user["id"]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Administrators cannot deactivate their own account")

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, username, status FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

        new_status = "deactivated" if user["status"] == "active" else "active"
        cur.execute("UPDATE users SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (new_status, user_id))

    action_label = "USER_DEACTIVATED" if new_status == "deactivated" else "USER_ACTIVATED"
    log_audit_event(
        action=action_label,
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="User",
        target_id=str(user_id),
        details=f"Admin changed status of {user['username']} to {new_status}",
        ip_address=client_ip
    )

    return {"message": f"User status changed to {new_status}", "new_status": new_status}

@router.get("/roles/all")
def get_available_roles():
    """Returns available roles in the platform."""
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, role_name, description FROM roles")
        return {"roles": [dict(r) for r in cur.fetchall()]}
