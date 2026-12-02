import asyncio
import hmac
import json
import os
import secrets
import struct
from contextlib import asynccontextmanager
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from browser_manager import BrowserWorkerManager

load_dotenv()

WORKER_HOST = os.getenv("BROWSER_WORKER_HOST", "127.0.0.1")
WORKER_PORT = int(os.getenv("BROWSER_WORKER_PORT", "8090"))
WORKER_SECRET = os.getenv("BROWSER_WORKER_SECRET", "").strip()
if not WORKER_SECRET:
    # Ephemeral runtime secret if not provided via environment variable (never hardcoded).
    WORKER_SECRET = secrets.token_urlsafe(32)

EXTRA_BLOCKED_HOSTS = {
    h.strip().lower()
    for h in os.getenv("SSRF_EXTRA_BLOCKED_HOSTS", "127.0.0.1,localhost").split(",")
    if h.strip()
}

manager = BrowserWorkerManager(
    max_active_rooms=int(os.getenv("MAX_ACTIVE_ROOMS", "3")),
    max_private_sessions=int(os.getenv("MAX_PRIVATE_SESSIONS", "4")),
    max_tabs_per_room=int(os.getenv("MAX_TABS_PER_ROOM", "6")),
    idle_timeout_seconds=int(os.getenv("IDLE_TIMEOUT_SECONDS", "900")),
    max_download_bytes=int(os.getenv("MAX_DOWNLOAD_BYTES", str(25 * 1024 * 1024))),
    download_ttl_seconds=int(os.getenv("DOWNLOAD_TTL_SECONDS", "300")),
    screencast_quality=int(os.getenv("SCREENCAST_QUALITY", "65")),
    screencast_max_width=int(os.getenv("SCREENCAST_MAX_WIDTH", "1280")),
    screencast_max_height=int(os.getenv("SCREENCAST_MAX_HEIGHT", "720")),
    screencast_every_nth_frame=int(os.getenv("SCREENCAST_EVERY_NTH_FRAME", "2")),
    screencast_format=os.getenv("SCREENCAST_FORMAT", "jpeg").strip().lower(),
    extra_blocked_hosts=EXTRA_BLOCKED_HOSTS,
    browser_channel=os.getenv("BROWSER_CHANNEL", "chrome"),
    chrome_executable_path=os.getenv("CHROME_EXECUTABLE_PATH", ""),
    default_new_tab_url=os.getenv("DEFAULT_NEW_TAB_URL", "https://www.google.com/"),
    filter_auto_update=os.getenv("FILTER_AUTO_UPDATE", "true").lower() in ("1", "true", "yes"),
    prewarm_browser=os.getenv("PREWARM_BROWSER", "true").lower() in ("1", "true", "yes"),
    enable_audio_capture=os.getenv("ENABLE_AUDIO_CAPTURE", "true").lower() in ("1", "true", "yes"),
)

# Authoritative room download permissions synced from FastAPI control plane:
# room_code -> {"host": str, "downloadAllowed": set[str]}
room_download_perms: dict[str, dict[str, Any]] = {}


class _InternalWSClient:
    def __init__(self, ws: WebSocket):
        self.ws = ws
        self.control_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=256)
        self.latest_frames: dict[str, str] = {}
        self.notify = asyncio.Event()
        self.task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self.task is None:
            self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
            self.task = None

    def enqueue(self, payload: dict, encoded: str) -> None:
        if payload.get("type") == "FRAME":
            skey = payload.get("sessionKey", "")
            self.latest_frames[skey] = encoded
        else:
            if self.control_queue.full():
                try:
                    self.control_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                self.control_queue.put_nowait(encoded)
            except asyncio.QueueFull:
                pass
        self.notify.set()

    async def _run(self) -> None:
        try:
            while True:
                await self.notify.wait()
                self.notify.clear()
                while not self.control_queue.empty():
                    await self.ws.send_text(self.control_queue.get_nowait())
                if self.latest_frames:
                    frames = list(self.latest_frames.values())
                    self.latest_frames.clear()
                    for f_msg in frames:
                        await self.ws.send_text(f_msg)
                if not self.control_queue.empty() or self.latest_frames:
                    self.notify.set()
        except asyncio.CancelledError:
            pass
        except Exception:
            internal_ws_clients.discard(self)


internal_ws_clients: set[_InternalWSClient] = set()


class _InternalAudioWSClient:
    def __init__(self, ws: WebSocket):
        self.ws = ws
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=64)
        self.task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self.task is None:
            self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
            self.task = None

    def enqueue(self, packet: bytes) -> None:
        if self.queue.full():
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            self.queue.put_nowait(packet)
        except asyncio.QueueFull:
            pass

    async def _run(self) -> None:
        try:
            while True:
                packet = await self.queue.get()
                await self.ws.send_bytes(packet)
        except asyncio.CancelledError:
            pass
        except Exception:
            internal_audio_clients.discard(self)


internal_audio_clients: set[_InternalAudioWSClient] = set()


async def check_download_permission(room_code: str, username: str) -> bool:
    perms = room_download_perms.get(room_code)
    if not perms:
        return False
    if username == perms.get("host"):
        return True
    return username in perms.get("downloadAllowed", set())


manager._permission_checker = check_download_permission


async def broadcast_worker_event(payload: dict) -> None:
    if not internal_ws_clients:
        return
    message = json.dumps(payload)
    for client in list(internal_ws_clients):
        client.enqueue(payload, message)


async def broadcast_worker_audio(meta: dict, audio_bytes: bytes) -> None:
    if not internal_audio_clients:
        return
    hdr = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    packet = struct.pack("!H", len(hdr)) + hdr + audio_bytes
    for client in list(internal_audio_clients):
        client.enqueue(packet)


manager.set_event_callback(broadcast_worker_event)
manager.set_audio_callback(broadcast_worker_audio)


def verify_secret(provided: Optional[str]) -> None:
    if not provided or not hmac.compare_digest(provided, WORKER_SECRET):
        raise HTTPException(status_code=401, detail="Unauthorized worker request")


@asynccontextmanager
async def lifespan(_: FastAPI):
    await manager.start()
    try:
        yield
    finally:
        await manager.stop()


app = FastAPI(title="SyncStream Local Browser Worker", lifespan=lifespan)


class EnsureSessionRequest(BaseModel):
    roomCode: str
    hostUsername: str
    isPrivate: bool = False
    username: str = ""


class ActionRequest(BaseModel):
    roomCode: str
    hostUsername: str
    isPrivate: bool = False
    username: str
    actor: str
    payload: dict[str, Any]


class PolicyRequest(BaseModel):
    roomCode: str
    isPrivate: bool = False
    username: str = ""
    policy: dict[str, Any]


class DownloadPermissionsRequest(BaseModel):
    hostUsername: str
    downloadAllowedUsers: list[str]


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.get("/health")
async def health(x_worker_secret: Optional[str] = Header(None)):
    verify_secret(x_worker_secret)
    return {"status": "ok", "metrics": manager.get_resource_metrics()}


@app.post("/internal/sessions/ensure")
async def ensure_session(
    req: EnsureSessionRequest,
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    if req.roomCode not in room_download_perms:
        room_download_perms[req.roomCode] = {
            "host": req.hostUsername,
            "downloadAllowed": {req.hostUsername},
        }
    try:
        key = manager.make_session_key(req.roomCode, is_private=req.isPrivate, username=req.username)
        existed = key in manager.sessions
        session = await manager.get_or_create_session(
            room_code=req.roomCode,
            host_username=req.hostUsername,
            is_private=req.isPrivate,
            username=req.username,
        )
        if existed:
            active_tab = session.tabs.get(session.active_tab_id or "")
            if not active_tab or not active_tab.screencasting:
                await manager.capture_single_frame(session)
        return manager.serialize_session(session)
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc))


@app.post("/internal/sessions/action")
async def session_action(
    req: ActionRequest,
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    key = manager.make_session_key(req.roomCode, is_private=req.isPrivate, username=req.username)
    session = manager.sessions.get(key)
    if not session:
        session = await manager.get_or_create_session(
            room_code=req.roomCode,
            host_username=req.hostUsername,
            is_private=req.isPrivate,
            username=req.username,
        )
    try:
        result = await manager.execute_action(session, actor=req.actor, payload=req.payload)
        return {"result": result, "state": manager.serialize_session(session)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/internal/sessions/policy")
async def update_policy(
    req: PolicyRequest,
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    key = manager.make_session_key(req.roomCode, is_private=req.isPrivate, username=req.username)
    session = manager.sessions.get(key)
    if not session:
        raise HTTPException(status_code=404, detail="Browser session not active")
    state = await manager.set_policy(session, req.policy)
    return state


@app.post("/internal/sessions/history/clear")
async def clear_history(
    roomCode: str = Query(...),
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    key = manager.make_session_key(roomCode, is_private=False)
    session = manager.sessions.get(key)
    if not session:
        return {"ok": True, "history": []}
    return await manager.clear_history(session)


@app.post("/internal/rooms/{room_code}/download-permissions")
async def sync_download_permissions(
    room_code: str,
    req: DownloadPermissionsRequest,
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    allowed = set(req.downloadAllowedUsers)
    allowed.add(req.hostUsername)
    room_download_perms[room_code] = {
        "host": req.hostUsername,
        "downloadAllowed": allowed,
    }
    return {"ok": True}


@app.delete("/internal/sessions/{room_code}")
async def close_room_sessions(
    room_code: str,
    isPrivate: bool = Query(False),
    username: str = Query(""),
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    if isPrivate and username:
        await manager.close_session(manager.make_session_key(room_code, is_private=True, username=username))
    else:
        await manager.close_room_sessions(room_code)
        room_download_perms.pop(room_code, None)
    return {"ok": True}


@app.get("/internal/downloads/{download_id}")
async def fetch_download(
    download_id: str,
    roomCode: str = Query(...),
    username: str = Query(...),
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    item = manager.downloads.pop_for_transfer(download_id, room_code=roomCode, username=username)
    if not item or not item.file_path.exists():
        raise HTTPException(status_code=404, detail="Download not found or expired")

    def stream_and_cleanup():
        try:
            with open(item.file_path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    yield chunk
        finally:
            manager.downloads.delete_file(item.file_path)

    headers = {
        "Content-Disposition": f'attachment; filename="{item.filename}"',
        "Content-Length": str(item.size),
    }
    return StreamingResponse(stream_and_cleanup(), media_type=item.content_type, headers=headers)


@app.websocket("/internal/events")
async def worker_events_ws(websocket: WebSocket):
    secret = websocket.headers.get("x-worker-secret")
    if not secret or not hmac.compare_digest(secret, WORKER_SECRET):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    client = _InternalWSClient(websocket)
    client.start()
    internal_ws_clients.add(client)
    try:
        while True:
            # Keepalive / ping from backend control plane
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        internal_ws_clients.discard(client)
        await client.stop()


@app.websocket("/internal/audio")
async def worker_audio_ws(websocket: WebSocket):
    secret = websocket.headers.get("x-worker-secret")
    if not secret or not hmac.compare_digest(secret, WORKER_SECRET):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    client = _InternalAudioWSClient(websocket)
    client.start()
    internal_audio_clients.add(client)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        internal_audio_clients.discard(client)
        await client.stop()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=WORKER_HOST, port=WORKER_PORT)
