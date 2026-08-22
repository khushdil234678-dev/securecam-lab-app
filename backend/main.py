import os
import secrets
import time
from datetime import datetime, timezone
from typing import Dict, Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from passlib.context import CryptContext
from starlette.websockets import WebSocketState

load_dotenv()

app = FastAPI(title="SecureCam Lab Backend", version="1.0.0")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

FRONTEND_URL = os.getenv("FRONTEND_URL", "https://YOUR-DASHBOARD-DOMAIN")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
SESSION_TTL = 300

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_URL],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

sessions: Dict[str, Dict[str, Any]] = {}
dashboard_sessions: Dict[str, float] = {}
failed_logins: Dict[str, list] = {}
events = []


class LoginRequest(BaseModel):
    password: str


def now() -> float:
    return time.time()


def log_event(level: str, message: str, session_id: str | None = None):
    events.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "message": message,
        "session_id": session_id,
    })
    if len(events) > 500:
        del events[:-500]


def cleanup():
    cutoff = now() - SESSION_TTL
    expired = [sid for sid, s in sessions.items() if s["last_activity"] < cutoff]
    for sid in expired:
        sessions.pop(sid, None)
        log_event("INFO", "Session timeout", sid)

    expired_dash = [sid for sid, t in dashboard_sessions.items() if t < cutoff]
    for sid in expired_dash:
        dashboard_sessions.pop(sid, None)


def dashboard_auth(request: Request) -> str:
    cleanup()
    sid = request.cookies.get("securecam_dashboard")
    if not sid or sid not in dashboard_sessions:
        raise HTTPException(status_code=401, detail="Unauthorized")
    dashboard_sessions[sid] = now()
    return sid


def session_snapshot(session: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "session_id": session["session_id"],
        "game_status": session["game_status"],
        "security_score": session["security_score"],
        "permissions": session["permissions"],
        "camera_active": session["camera_active"],
        "user_consent": session["user_consent"],
        "last_activity": session["last_activity"],
    }


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "securecam-backend"}


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, response: Response):
    if not DASHBOARD_PASSWORD or not SESSION_SECRET:
        raise HTTPException(status_code=503, detail="Authentication is not configured")

    ip = request.client.host if request.client else "unknown"
    recent = [t for t in failed_logins.get(ip, []) if now() - t < 60]
    failed_logins[ip] = recent
    if len(recent) >= 8:
        time.sleep(1.5)
        raise HTTPException(status_code=429, detail="Incorrect password. Please try again.")

    # Educational deployment uses an environment secret. It is never returned to the client.
    valid = secrets.compare_digest(payload.password, DASHBOARD_PASSWORD)
    if not valid:
        failed_logins[ip].append(now())
        log_event("WARNING", "Failed dashboard login")
        raise HTTPException(status_code=401, detail="Incorrect password. Please try again.")

    dash_sid = secrets.token_urlsafe(32)
    dashboard_sessions[dash_sid] = now()
    response.set_cookie(
        "securecam_dashboard",
        dash_sid,
        httponly=True,
        secure=True,
        samesite="none",
        max_age=SESSION_TTL,
    )
    log_event("SUCCESS", "Dashboard login")
    return {"authenticated": True}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    sid = request.cookies.get("securecam_dashboard")
    if sid:
        dashboard_sessions.pop(sid, None)
    response.delete_cookie("securecam_dashboard")
    log_event("INFO", "Dashboard logout")
    return {"authenticated": False}


@app.post("/api/sessions")
def create_session():
    # This endpoint is intended for an authenticated Android app session.
    # In a production deployment, add an app-specific authentication mechanism.
    sid = "SC-" + secrets.token_hex(4).upper()
    sessions[sid] = {
        "session_id": sid,
        "created": now(),
        "last_activity": now(),
        "game_status": "PLAYING",
        "security_score": 0,
        "user_consent": False,
        "camera_active": False,
        "permissions": {
            "camera": "NOT AUTHORIZED",
            "microphone": "NOT AUTHORIZED",
            "location": "NOT AUTHORIZED",
            "photos": "NOT SELECTED",
            "files": "NOT SELECTED",
        },
    }
    log_event("INFO", "Game started", sid)
    return {"session_id": sid}


@app.get("/api/sessions")
def list_sessions(request: Request):
    dashboard_auth(request)
    cleanup()
    return [session_snapshot(s) for s in sessions.values()]


@app.get("/api/session/{session_id}")
def get_session(session_id: str, request: Request):
    dashboard_auth(request)
    cleanup()
    s = sessions.get(session_id)
    if not s:
        raise HTTPException(status_code=404, detail="Session not found")
    return session_snapshot(s)


@app.get("/api/events")
def get_events(request: Request):
    dashboard_auth(request)
    return list(reversed(events[-100:]))


@app.websocket("/ws/dashboard")
async def dashboard_ws(websocket: WebSocket):
    sid = websocket.cookies.get("securecam_dashboard")
    if not sid or sid not in dashboard_sessions:
        await websocket.close(code=4401)
        return
    dashboard_sessions[sid] = now()
    await websocket.accept()
    try:
        while True:
            cleanup()
            await websocket.send_json({
                "type": "dashboard_update",
                "sessions": [session_snapshot(s) for s in sessions.values()],
                "events": list(reversed(events[-30:])),
            })
            await __import__("asyncio").sleep(2)
    except WebSocketDisconnect:
        pass


@app.websocket("/ws/signaling")
async def signaling_ws(websocket: WebSocket):
    # Signaling channel requires a valid SecureCam session ID.
    session_id = websocket.query_params.get("session_id")
    if not session_id or session_id not in sessions:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    sessions[session_id]["last_activity"] = now()
    log_event("SUCCESS", "Authorized WebRTC signaling connection established", session_id)
    try:
        while True:
            message = await websocket.receive_json()
            sessions[session_id]["last_activity"] = now()
            # Relay signaling messages only to an authorized peer in a real deployment.
            await websocket.send_json({"type": "signaling_ack", "message": message})
    except WebSocketDisconnect:
        log_event("INFO", "WebRTC signaling connection closed", session_id)
