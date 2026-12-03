import asyncio
from collections import OrderedDict, deque
import hmac
import json
import logging
import os
import secrets
import struct
import time
from contextlib import asynccontextmanager
from typing import Any, Optional, Union

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from browser_manager import BrowserWorkerManager

load_dotenv()

logger = logging.getLogger("syncstream.worker")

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
    screencast_quality=int(os.getenv("SCREENCAST_QUALITY", "46")),
    screencast_max_width=int(os.getenv("SCREENCAST_MAX_WIDTH", "960")),
    screencast_max_height=int(os.getenv("SCREENCAST_MAX_HEIGHT", "540")),
    screencast_every_nth_frame=int(os.getenv("SCREENCAST_EVERY_NTH_FRAME", "1")),
    screencast_format=os.getenv("SCREENCAST_FORMAT", "webp").strip().lower(),
    extra_blocked_hosts=EXTRA_BLOCKED_HOSTS,
    browser_channel=os.getenv("BROWSER_CHANNEL", "chrome"),
    chrome_executable_path=os.getenv("CHROME_EXECUTABLE_PATH", ""),
    default_new_tab_url=os.getenv("DEFAULT_NEW_TAB_URL", "https://www.google.com/"),
    filter_auto_update=os.getenv("FILTER_AUTO_UPDATE", "true").lower() in ("1", "true", "yes"),
    prewarm_browser=os.getenv("PREWARM_BROWSER", "false").lower() in ("1", "true", "yes"),
    enable_audio_capture=os.getenv("ENABLE_AUDIO_CAPTURE", "true").lower() in ("1", "true", "yes"),
)

# Authoritative room download permissions synced from FastAPI control plane:
# room_code -> {"host": str, "downloadAllowed": set[str]}
room_download_perms: dict[str, dict[str, Any]] = {}


# Bounded wait for worker->backend WS frame send before issuing CDP screencastFrameAck (ms).
SCREENCAST_ACK_TIMEOUT_MS = max(50, min(500, int(os.getenv("SCREENCAST_ACK_TIMEOUT_MS", "135"))))
FRAME_SEND_ACK_TIMEOUT_S = SCREENCAST_ACK_TIMEOUT_MS / 1000.0
_frame_ack_timeouts: int = 0
_action_stats: dict[str, Any] = {
    "count": 0,
    "exec_total_ms": 0.0,
    "exec_max_ms": 0.0,
    "mouse_moves_coalesced": 0,
}
_video_stats: dict[str, Any] = {
    "frames": 0,
    "bytes_total": 0,
    "started_at": 0.0,
}


class _InternalWSClient:
    def __init__(self, ws: WebSocket, client_set: Optional[set] = None):
        self.ws = ws
        self.client_set = client_set
        self.control_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=256)
        self.latest_frames: dict[str, tuple[Union[str, bytes], Optional[asyncio.Future]]] = {}
        self.notify = asyncio.Event()
        self.task: Optional[asyncio.Task] = None
        self._inflight_frame_future: Optional[asyncio.Future] = None
        self.dropped_frames: int = 0
        self.frame_send_count: int = 0
        self.frame_send_total_ms: float = 0.0
        self.frame_send_max_ms: float = 0.0

    @staticmethod
    def _resolve_future(fut: Optional[asyncio.Future], result: bool) -> None:
        if fut is not None and not fut.done():
            fut.set_result(result)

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
        self._resolve_future(self._inflight_frame_future, False)
        self._inflight_frame_future = None
        for _skey, (_msg, pending_fut) in list(self.latest_frames.items()):
            self._resolve_future(pending_fut, False)
        self.latest_frames.clear()

    def enqueue(self, payload: dict, encoded: Union[str, bytes]) -> Optional[asyncio.Future]:
        if payload.get("type") == "FRAME":
            skey = payload.get("sessionKey", "")
            prev = self.latest_frames.get(skey)
            if prev is not None:
                _, old_fut = prev
                self.dropped_frames += 1
                self._resolve_future(old_fut, False)
            loop = asyncio.get_running_loop()
            fut: asyncio.Future = loop.create_future()
            self.latest_frames[skey] = (encoded, fut)
            self.notify.set()
            return fut
        else:
            if not isinstance(encoded, str):
                return None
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
            return None

    async def _run(self) -> None:
        try:
            while True:
                await self.notify.wait()
                self.notify.clear()
                while not self.control_queue.empty():
                    await self.ws.send_text(self.control_queue.get_nowait())
                if self.latest_frames:
                    frames = list(self.latest_frames.items())
                    self.latest_frames.clear()
                    for _skey, (f_msg, done_fut) in frames:
                        self._inflight_frame_future = done_fut
                        t_send = time.perf_counter()
                        sent_ok = False
                        try:
                            if isinstance(f_msg, (bytes, bytearray)):
                                await self.ws.send_bytes(bytes(f_msg))
                            else:
                                await self.ws.send_text(f_msg)
                            sent_ok = True
                            dur_ms = (time.perf_counter() - t_send) * 1000.0
                            self.frame_send_count += 1
                            self.frame_send_total_ms += dur_ms
                            if dur_ms > self.frame_send_max_ms:
                                self.frame_send_max_ms = dur_ms
                        finally:
                            self._inflight_frame_future = None
                            self._resolve_future(done_fut, sent_ok)
                if not self.control_queue.empty() or self.latest_frames:
                    self.notify.set()
        except asyncio.CancelledError:
            pass
        except Exception:
            if self.client_set is not None:
                self.client_set.discard(self)
            else:
                internal_ws_clients.discard(self)
        finally:
            self._resolve_future(self._inflight_frame_future, False)
            self._inflight_frame_future = None
            for _skey, (_msg, pending_fut) in list(self.latest_frames.items()):
                self._resolve_future(pending_fut, False)
            self.latest_frames.clear()


internal_ws_clients: set[_InternalWSClient] = set()
internal_video_clients: set[_InternalWSClient] = set()


class _InternalAudioWSClient:
    def __init__(self, ws: WebSocket):
        self.ws = ws
        self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=48)
        self.dropped_packets: int = 0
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

    def enqueue(self, packet: bytes) -> bool:
        dropped = False
        if self.queue.full():
            try:
                self.queue.get_nowait()
                self.dropped_packets += 1
                dropped = True
            except asyncio.QueueEmpty:
                pass
        try:
            self.queue.put_nowait(packet)
        except asyncio.QueueFull:
            self.dropped_packets += 1
            dropped = True
        return dropped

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


def _get_uplink_stats() -> tuple[float, int]:
    all_video_carriers = list(internal_video_clients) + list(internal_ws_clients)
    total_cnt = sum(c.frame_send_count for c in all_video_carriers)
    total_ms = sum(c.frame_send_total_ms for c in all_video_carriers)
    avg_ms = (total_ms / total_cnt) if total_cnt else 0.0
    return avg_ms, _frame_ack_timeouts


manager._permission_checker = check_download_permission
manager._uplink_stats_provider = _get_uplink_stats


_VIDEO_FRAME_MAGIC = b"SV"
_VIDEO_FRAME_VERSION = 1
_VIDEO_FRAME_HDR_STRUCT = struct.Struct("!2sBBHHdIBBB")
_VIDEO_FRAME_MAX_BYTES = 2 * 1024 * 1024


def encode_binary_video_frame(payload: dict) -> Optional[bytes]:
    raw_data = payload.get("data")
    if not isinstance(raw_data, (bytes, bytearray)) or not raw_data:
        return None
    if len(raw_data) > _VIDEO_FRAME_MAX_BYTES:
        return None
    room_b = str(payload.get("roomCode", "")).encode("utf-8")[:255]
    owner_b = str(payload.get("ownerUsername", "")).encode("utf-8")[:255]
    tab_b = str(payload.get("tabId", "")).encode("utf-8")[:255]
    if not room_b or not tab_b:
        return None
    width = max(1, min(4096, int(payload.get("width", 960))))
    height = max(1, min(4096, int(payload.get("height", 540))))
    ts_ms = float(payload.get("timestampMs", 0.0))
    is_private = bool(payload.get("isPrivate", False))
    fmt = str(payload.get("format", "jpeg")).lower()
    fmt_code = 1 if fmt == "webp" else 0
    flags = (1 if is_private else 0) | ((fmt_code & 0x03) << 1)
    hdr = _VIDEO_FRAME_HDR_STRUCT.pack(
        _VIDEO_FRAME_MAGIC,
        _VIDEO_FRAME_VERSION,
        flags,
        width,
        height,
        ts_ms,
        len(raw_data),
        len(room_b),
        len(owner_b),
        len(tab_b),
    )
    return hdr + room_b + owner_b + tab_b + bytes(raw_data)


async def broadcast_worker_event(payload: dict) -> None:
    global _frame_ack_timeouts
    is_frame = payload.get("type") == "FRAME"
    if is_frame:
        target_clients = list(internal_video_clients) if internal_video_clients else list(internal_ws_clients)
    else:
        target_clients = list(internal_ws_clients)
    if not target_clients:
        return
    if is_frame and isinstance(payload.get("data"), (bytes, bytearray)):
        encoded: Optional[Union[str, bytes]] = encode_binary_video_frame(payload)
        if encoded is None:
            return
        now_m = time.monotonic()
        if _video_stats["started_at"] <= 0.0:
            _video_stats["started_at"] = now_m
        _video_stats["frames"] += 1
        _video_stats["bytes_total"] += len(encoded)
    else:
        encoded = json.dumps(payload)
    futs: list[asyncio.Future] = []
    for client in target_clients:
        fut = client.enqueue(payload, encoded)
        if is_frame and fut is not None:
            futs.append(fut)
    if futs:
        _done, pending = await asyncio.wait(futs, timeout=FRAME_SEND_ACK_TIMEOUT_S)
        if pending:
            _frame_ack_timeouts += 1


_AUDIO_V2_MAGIC = 0xFFFF
_AUDIO_V2_VERSION = 1


async def broadcast_worker_audio(meta: dict, audio_bytes: bytes) -> None:
    if not internal_audio_clients:
        return
    room_b = str(meta.get("roomCode", "")).encode("utf-8")[:255]
    owner_b = str(meta.get("ownerUsername", "")).encode("utf-8")[:255]
    flags = (1 if meta.get("isPrivate") else 0) | (2 if meta.get("reset") else 0)
    seq = int(meta.get("seq", 0)) & 0xFFFFFFFF
    ts_ms = float(meta.get("tsMs", 0.0))
    packet = (
        struct.pack(
            "!HBBIdBB",
            _AUDIO_V2_MAGIC,
            _AUDIO_V2_VERSION,
            flags,
            seq,
            ts_ms,
            len(room_b),
            len(owner_b),
        )
        + room_b
        + owner_b
        + audio_bytes
    )
    any_dropped = False
    for client in list(internal_audio_clients):
        if client.enqueue(packet):
            any_dropped = True
    if any_dropped:
        skey = meta.get("sessionKey")
        sess = manager.sessions.get(skey) if skey else None
        if sess is not None:
            sess._audio_packets_dropped += 1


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
    actionId: Optional[str] = None
    includeState: bool = True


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
    metrics = manager.get_resource_metrics()
    metrics["audioWsDropped"] = sum(c.dropped_packets for c in internal_audio_clients)
    metrics["frameAckTimeoutMs"] = SCREENCAST_ACK_TIMEOUT_MS
    metrics["frameAckTimeouts"] = _frame_ack_timeouts
    all_video_carriers = list(internal_video_clients) + list(internal_ws_clients)
    metrics["videoClientsConnected"] = len(internal_video_clients)
    metrics["workerWsDroppedFrames"] = sum(c.dropped_frames for c in all_video_carriers)
    total_cnt = sum(c.frame_send_count for c in all_video_carriers)
    total_ms = sum(c.frame_send_total_ms for c in all_video_carriers)
    metrics["frameSendAvgMs"] = round(total_ms / total_cnt, 2) if total_cnt else 0.0
    metrics["frameSendMaxMs"] = round(max((c.frame_send_max_ms for c in all_video_carriers), default=0.0), 2)
    act_cnt = _action_stats["count"]
    metrics["actionCount"] = act_cnt
    metrics["actionExecAvgMs"] = round(_action_stats["exec_total_ms"] / act_cnt, 2) if act_cnt else 0.0
    metrics["actionExecMaxMs"] = round(_action_stats["exec_max_ms"], 2)
    metrics["mouseMovesCoalesced"] = _action_stats["mouse_moves_coalesced"]
    vid_frames = _video_stats["frames"]
    metrics["avgFrameBytes"] = round(_video_stats["bytes_total"] / vid_frames) if vid_frames else 0
    if vid_frames and _video_stats["started_at"] > 0.0:
        vid_elapsed = max(0.001, time.monotonic() - _video_stats["started_at"])
        metrics["videoAvgFps"] = round(vid_frames / vid_elapsed, 2)
    else:
        metrics["videoAvgFps"] = 0.0
    return {"status": "ok", "metrics": metrics}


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


_RECENT_ACTION_MAX = 2048
_recent_action_results: OrderedDict[str, tuple[int, dict[str, Any]]] = OrderedDict()


async def _execute_session_action(
    room_code: str,
    host_username: str,
    is_private: bool,
    username: str,
    actor: str,
    payload: dict[str, Any],
    action_id: Optional[str] = None,
    include_state: bool = True,
) -> tuple[int, dict[str, Any]]:
    key = manager.make_session_key(room_code, is_private=is_private, username=username)
    dedupe_key = f"{key}:{action_id}" if action_id else None
    if dedupe_key and dedupe_key in _recent_action_results:
        _recent_action_results.move_to_end(dedupe_key)
        return _recent_action_results[dedupe_key]

    session = manager.sessions.get(key)
    if not session:
        session = await manager.get_or_create_session(
            room_code=room_code,
            host_username=host_username,
            is_private=is_private,
            username=username,
        )
    try:
        result = await manager.execute_action(session, actor=actor, payload=payload)
        body: dict[str, Any] = {"result": result}
        if include_state:
            body["state"] = manager.serialize_session(session)
        outcome = (200, body)
    except ValueError as exc:
        outcome = (400, {"detail": str(exc)})
    except Exception as exc:
        outcome = (500, {"detail": str(exc)})

    if dedupe_key:
        _recent_action_results[dedupe_key] = outcome
        while len(_recent_action_results) > _RECENT_ACTION_MAX:
            _recent_action_results.popitem(last=False)
    return outcome


@app.post("/internal/sessions/action")
async def session_action(
    req: ActionRequest,
    x_worker_secret: Optional[str] = Header(None),
):
    verify_secret(x_worker_secret)
    status_code, body = await _execute_session_action(
        room_code=req.roomCode,
        host_username=req.hostUsername,
        is_private=req.isPrivate,
        username=req.username,
        actor=req.actor,
        payload=req.payload,
        action_id=req.actionId,
        include_state=req.includeState,
    )
    if status_code >= 400:
        raise HTTPException(status_code=status_code, detail=body.get("detail", "Action failed"))
    return body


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
    client = _InternalWSClient(websocket, client_set=internal_ws_clients)
    client.start()
    internal_ws_clients.add(client)

    ws_action_deque: deque[dict[str, Any]] = deque()
    ws_action_event = asyncio.Event()
    _NON_BLOCKING_NAV_ACTIONS = {"navigate", "reload", "back", "forward"}
    bg_action_tasks: set[asyncio.Task] = set()

    async def _run_one_ws_action(msg: dict[str, Any]) -> None:
        action_id = msg.get("actionId")
        payload = msg.get("payload") or {}
        t_exec = time.perf_counter()
        status_code, body = await _execute_session_action(
            room_code=str(msg.get("roomCode", "")),
            host_username=str(msg.get("hostUsername", "")),
            is_private=bool(msg.get("isPrivate", False)),
            username=str(msg.get("username", "")),
            actor=str(msg.get("actor", "")),
            payload=payload,
            action_id=action_id,
            include_state=False,
        )
        exec_ms = round((time.perf_counter() - t_exec) * 1000.0, 2)
        _action_stats["count"] += 1
        _action_stats["exec_total_ms"] += exec_ms
        if exec_ms > _action_stats["exec_max_ms"]:
            _action_stats["exec_max_ms"] = exec_ms
        log_fn = logger.info if exec_ms >= 50.0 else logger.debug
        log_fn(
            "[WorkerAction] room=%s action=%s status=%s execMs=%.2f noAck=%s",
            msg.get("roomCode", ""),
            payload.get("action", ""),
            status_code,
            exec_ms,
            bool(msg.get("noAck")),
        )
        if action_id and (not msg.get("noAck") or status_code >= 400):
            ack_payload = {
                "type": "ACTION_ACK",
                "actionId": action_id,
                "ok": status_code < 400,
                "status": status_code,
                "execMs": exec_ms,
                "error": body.get("detail") if status_code >= 400 else None,
            }
            client.enqueue(ack_payload, json.dumps(ack_payload))

    async def _ws_action_worker() -> None:
        try:
            while True:
                await ws_action_event.wait()
                ws_action_event.clear()
                while ws_action_deque:
                    msg = ws_action_deque.popleft()
                    payload = msg.get("payload") or {}
                    if payload.get("action") in _NON_BLOCKING_NAV_ACTIONS:
                        t = asyncio.create_task(_run_one_ws_action(msg))
                        bg_action_tasks.add(t)
                        t.add_done_callback(bg_action_tasks.discard)
                        continue
                    await _run_one_ws_action(msg)
        except asyncio.CancelledError:
            for t in list(bg_action_tasks):
                t.cancel()
            bg_action_tasks.clear()

    ws_action_task = asyncio.create_task(_ws_action_worker())
    try:
        while True:
            raw = await websocket.receive_text()
            if not raw or raw == "ping":
                continue
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if isinstance(msg, dict) and msg.get("type") == "ADAPT_HINT":
                manager.update_adapt_hint(
                    room_code=str(msg.get("roomCode", "")),
                    is_private=bool(msg.get("isPrivate", False)),
                    owner_username=str(msg.get("ownerUsername", "")),
                    hint=msg,
                )
                continue
            if isinstance(msg, dict) and msg.get("type") == "ACTION":
                payload = msg.get("payload") or {}
                if payload.get("action") == "mouse_move" and ws_action_deque:
                    tail = ws_action_deque[-1]
                    tail_payload = tail.get("payload") or {}
                    if (
                        tail_payload.get("action") == "mouse_move"
                        and tail.get("roomCode") == msg.get("roomCode")
                        and bool(tail.get("isPrivate")) == bool(msg.get("isPrivate"))
                        and tail.get("username") == msg.get("username")
                    ):
                        tail_payload["x"] = payload.get("x", 0)
                        tail_payload["y"] = payload.get("y", 0)
                        tail["actionId"] = msg.get("actionId")
                        tail["noAck"] = bool(msg.get("noAck"))
                        _action_stats["mouse_moves_coalesced"] += 1
                        ws_action_event.set()
                        continue
                ws_action_deque.append(msg)
                ws_action_event.set()
    except WebSocketDisconnect:
        pass
    finally:
        ws_action_task.cancel()
        try:
            await ws_action_task
        except asyncio.CancelledError:
            pass
        ws_action_deque.clear()
        internal_ws_clients.discard(client)
        await client.stop()


@app.websocket("/internal/video")
async def worker_video_ws(websocket: WebSocket):
    secret = websocket.headers.get("x-worker-secret")
    if not secret or not hmac.compare_digest(secret, WORKER_SECRET):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    client = _InternalWSClient(websocket, client_set=internal_video_clients)
    client.start()
    internal_video_clients.add(client)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        internal_video_clients.discard(client)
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
