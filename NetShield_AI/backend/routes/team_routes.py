from fastapi import APIRouter, HTTPException, Depends, Request, status
from typing import List, Optional
from backend.database import get_db
from backend.models import TeamCreate, TeamUpdate, TeamMemberAdd
from backend.auth import require_roles, get_current_user
from backend.services.audit_service import log_audit_event

router = APIRouter(prefix="/api/teams", tags=["Team Management"])

@router.get("/")
def list_teams(current_user: dict = Depends(get_current_user)):
    """
    Returns list of teams and their members.
    Administrators and Team Leads see all teams; Analysts see teams they belong to.
    """
    with get_db() as conn:
        cur = conn.cursor()
        if current_user["role"] in ("Administrator", "Team Lead / Supervisor"):
            cur.execute("SELECT id, team_name, description, created_at FROM teams ORDER BY team_name ASC")
        else:
            cur.execute("""
                SELECT DISTINCT t.id, t.team_name, t.description, t.created_at
                FROM teams t
                JOIN team_members tm ON tm.team_id = t.id
                WHERE tm.user_id = ?
                ORDER BY t.team_name ASC
            """, (current_user["id"],))
        
        teams = [dict(row) for row in cur.fetchall()]

        # Attach member details to each team
        for team in teams:
            cur.execute("""
                SELECT 
                    u.id, u.name, u.username, u.email, u.status,
                    r.role_name as role,
                    tm.assigned_at
                FROM team_members tm
                JOIN users u ON u.id = tm.user_id
                LEFT JOIN user_roles ur ON ur.user_id = u.id
                LEFT JOIN roles r ON r.id = ur.role_id
                WHERE tm.team_id = ?
                ORDER BY u.name ASC
            """, (team["id"],))
            team["members"] = [dict(m) for m in cur.fetchall()]

        return {"teams": teams, "total": len(teams)}

@router.post("/", status_code=status.HTTP_201_CREATED)
def create_team(
    team_in: TeamCreate,
    current_user: dict = Depends(require_roles(["Administrator"])),
    request: Request = None
):
    """Administrator-only: creates a new security team."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id FROM teams WHERE LOWER(team_name) = ?", (team_in.team_name.strip().lower(),))
        if cur.fetchone():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="A team with this name already exists")

        cur.execute("""
            INSERT INTO teams (team_name, description)
            VALUES (?, ?)
        """, (team_in.team_name.strip(), team_in.description.strip() if team_in.description else None))
        new_team_id = cur.lastrowid

    log_audit_event(
        action="TEAM_CREATED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Team",
        target_id=str(new_team_id),
        details=f"Created team '{team_in.team_name}'",
        ip_address=client_ip
    )

    return {"message": "Team created successfully", "team_id": new_team_id}

@router.put("/{team_id}")
def update_team(
    team_id: int,
    team_up: TeamUpdate,
    current_user: dict = Depends(require_roles(["Administrator", "Team Lead / Supervisor"])),
    request: Request = None
):
    """Allows Administrator or Team Lead to update team description or name."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, team_name FROM teams WHERE id = ?", (team_id,))
        team = cur.fetchone()
        if not team:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found")

        updates = []
        params = []
        if team_up.team_name:
            updates.append("team_name = ?")
            params.append(team_up.team_name.strip())
        if team_up.description is not None:
            updates.append("description = ?")
            params.append(team_up.description.strip())

        if updates:
            params.append(team_id)
            cur.execute(f"UPDATE teams SET {', '.join(updates)} WHERE id = ?", params)

    log_audit_event(
        action="TEAM_UPDATED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Team",
        target_id=str(team_id),
        details=f"Updated team {team['team_name']}",
        ip_address=client_ip
    )

    return {"message": "Team updated successfully"}

@router.delete("/{team_id}")
def delete_team(
    team_id: int,
    current_user: dict = Depends(require_roles(["Administrator"])),
    request: Request = None
):
    """Administrator-only: deletes an existing team."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT team_name FROM teams WHERE id = ?", (team_id,))
        team = cur.fetchone()
        if not team:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found")

        cur.execute("DELETE FROM teams WHERE id = ?", (team_id,))

    log_audit_event(
        action="TEAM_DELETED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Team",
        target_id=str(team_id),
        details=f"Deleted team '{team['team_name']}'",
        ip_address=client_ip
    )

    return {"message": "Team deleted successfully"}

@router.post("/{team_id}/members")
def add_team_member(
    team_id: int,
    member_in: TeamMemberAdd,
    current_user: dict = Depends(require_roles(["Administrator", "Team Lead / Supervisor"])),
    request: Request = None
):
    """Adds an active user to the team."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        # Verify team exists
        cur.execute("SELECT team_name FROM teams WHERE id = ?", (team_id,))
        team = cur.fetchone()
        if not team:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found")

        # Verify user exists and is active
        cur.execute("SELECT username, status FROM users WHERE id = ?", (member_in.user_id,))
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        if user["status"] != "active":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot assign a deactivated user to a team")

        # Check duplicate assignment
        cur.execute("SELECT id FROM team_members WHERE team_id = ? AND user_id = ?", (team_id, member_in.user_id))
        if cur.fetchone():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User is already a member of this team")

        cur.execute("INSERT INTO team_members (team_id, user_id) VALUES (?, ?)", (team_id, member_in.user_id))

    log_audit_event(
        action="TEAM_MEMBER_ADDED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Team",
        target_id=str(team_id),
        details=f"Assigned user '{user['username']}' to team '{team['team_name']}'",
        ip_address=client_ip
    )

    return {"message": f"User {user['username']} added to team {team['team_name']}"}

@router.delete("/{team_id}/members/{user_id}")
def remove_team_member(
    team_id: int,
    user_id: int,
    current_user: dict = Depends(require_roles(["Administrator", "Team Lead / Supervisor"])),
    request: Request = None
):
    """Removes a user from a team."""
    client_ip = request.client.host if request and request.client else "127.0.0.1"

    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT team_name FROM teams WHERE id = ?", (team_id,))
        team = cur.fetchone()
        if not team:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found")

        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
        username = user["username"] if user else f"User#{user_id}"

        cur.execute("DELETE FROM team_members WHERE team_id = ? AND user_id = ?", (team_id, user_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User was not a member of this team")

    log_audit_event(
        action="TEAM_MEMBER_REMOVED",
        status="SUCCESS",
        actor_user_id=current_user["id"],
        actor_name=current_user["username"],
        target_type="Team",
        target_id=str(team_id),
        details=f"Removed user '{username}' from team '{team['team_name']}'",
        ip_address=client_ip
    )

    return {"message": f"Removed user from team {team['team_name']}"}
