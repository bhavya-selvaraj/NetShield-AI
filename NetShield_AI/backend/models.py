from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List, Any

# Authentication Models
class LoginRequest(BaseModel):
    username_or_email: str = Field(..., description="Username or email address")
    password: str = Field(..., min_length=4, description="Plaintext password")

class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, description="Full Name")
    username: str = Field(..., min_length=3, description="Unique Username")
    email: str = Field(..., description="Email address")
    password: str = Field(..., min_length=6, description="Plaintext password")
    role: Optional[str] = Field(default="Security Analyst", description="Initial Role")

class UserInfo(BaseModel):
    id: int
    name: str
    username: str
    email: str
    role: str
    status: str

class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserInfo

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=6)

# User Management Models
class UserCreate(BaseModel):
    name: str
    username: str
    email: str
    password: str = Field(..., min_length=6)
    role: str = Field(default="Security Analyst")

class UserUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = None
    status: Optional[str] = None

# Team Management Models
class TeamCreate(BaseModel):
    team_name: str
    description: Optional[str] = None

class TeamUpdate(BaseModel):
    team_name: Optional[str] = None
    description: Optional[str] = None

class TeamMemberAdd(BaseModel):
    user_id: int

# Network Monitoring Models (Tasks 1 & 2)
class PacketCreate(BaseModel):
    timestamp: Optional[str] = None
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str
    packet_size: int
    direction: Optional[str] = "Incoming"
    classification: Optional[str] = "Normal"
    info: Optional[str] = None

class AlertCreate(BaseModel):
    alert_type: str
    source_ip: str
    destination_ip: str
    severity: str = Field(..., pattern="^(Critical|High|Medium|Low)$")
    action: str = Field(default="Flagged", pattern="^(Blocked|Flagged|Logged)$")
    description: Optional[str] = None
    assigned_to: Optional[str] = None

class AlertIncidentUpdate(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(Open|Investigating|Resolved|Dismissed)$")
    severity: Optional[str] = Field(default=None, pattern="^(Critical|High|Medium|Low)$")
    action: Optional[str] = Field(default=None, pattern="^(Blocked|Flagged|Logged)$")
    assigned_to: Optional[str] = None
    incident_notes: Optional[str] = None

class EmailSettingsUpdate(BaseModel):
    enabled: bool = True
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str = ""
    smtp_password: Optional[str] = None
    from_email: str = ""
    use_tls: bool = True
    recipient_emails: str = ""
    notify_assigned_analyst: bool = True
    notify_admins_on_high: bool = True

class SendAlertEmailRequest(BaseModel):
    recipient_emails: Optional[str] = None

class AITrainRequest(BaseModel):
    dataset_name: str = Field(default="combined", pattern="^(cicids2017|unsw-nb15|combined)$")
    algorithm: str = Field(default="random_forest", pattern="^(random_forest|gradient_boosting|extra_trees|logistic_regression)$")
    cv_folds: int = Field(default=4, ge=2, le=5)

class AIWorkflowRequest(BaseModel):
    source_ip: str = "185.220.101.5"
    destination_ip: str = "192.168.1.20"
    protocol: str = "TCP"
    destination_port: int = Field(default=445, ge=0, le=65535)
    duration_ms: float = Field(default=0.3, ge=0.01)
    fwd_packets: float = Field(default=2, ge=1)
    bwd_packets: float = Field(default=0, ge=0)
    fwd_bytes: float = Field(default=512, ge=0)
    bwd_bytes: float = Field(default=0, ge=0)
    bytes_per_sec: Optional[float] = None
    packets_per_sec: Optional[float] = None
    state: Optional[str] = None
    escalate_alert: bool = False
