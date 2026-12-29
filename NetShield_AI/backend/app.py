import os
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

from backend.database import init_db
from backend.seed_data import seed_database
from backend.routes.auth_routes import router as auth_router
from backend.routes.user_routes import router as user_router
from backend.routes.team_routes import router as team_router
from backend.routes.audit_routes import router as audit_router
from backend.routes.traffic_routes import router as traffic_router
from backend.routes.dataset_routes import router as dataset_router
from backend.routes.anomaly_routes import router as anomaly_router
from backend.routes.prediction_routes import router as prediction_router
from backend.routes.alert_routes import router as alert_router
from backend.routes.analytics_routes import router as analytics_router
from backend.routes.ai_detection_routes import router as ai_detection_router

from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ensure database schema and initial telemetry are seeded on startup."""
    init_db()
    seed_database()
    yield

app = FastAPI(
    title="AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform",
    description="Fullstack Cybersecurity SOC Platform implementing RBAC User Management, Team Management, Audit Logging, and Protocol Analysis (TCP, UDP, HTTP, DNS, ICMP, ARP).",
    version="1.0.0",
    lifespan=lifespan
)

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Routers
app.include_router(auth_router)
app.include_router(user_router)
app.include_router(team_router)
app.include_router(audit_router)
app.include_router(traffic_router)
app.include_router(dataset_router)
app.include_router(anomaly_router)
app.include_router(prediction_router)
app.include_router(alert_router)
app.include_router(analytics_router)
app.include_router(ai_detection_router)

# Static files path
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

if os.path.exists(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
    css_dir = os.path.join(FRONTEND_DIR, "css")
    js_dir = os.path.join(FRONTEND_DIR, "js")
    if os.path.exists(css_dir):
        app.mount("/css", StaticFiles(directory=css_dir), name="css")
    if os.path.exists(js_dir):
        app.mount("/js", StaticFiles(directory=js_dir), name="js")

@app.get("/")
def serve_index():
    """Serves the main NIDS SOC Dashboard."""
    index_file = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)
    return {"message": "NetShield AI Backend API is running. Check /docs for Swagger API documentation."}

@app.get("/index.html")
@app.get("/login")
@app.get("/register")
@app.get("/dashboard")
def serve_index_routes():
    """Serves index.html for common SPA browser URLs."""
    index_file = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)
    return {"message": "NetShield AI Backend API is running. Check /docs for Swagger API documentation."}

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "AI-Powered NIDS & User Management Platform",
        "version": "1.0.0"
    }
