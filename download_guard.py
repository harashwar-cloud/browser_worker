import mimetypes
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".msp", ".ps1", ".psm1", ".psd1",
    ".sh", ".bash", ".zsh", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".scr", ".dll", ".sys", ".drv", ".hta", ".lnk", ".jar", ".cpl", ".reg",
    ".pif", ".app", ".dmg", ".pkg", ".deb", ".rpm", ".apk", ".iso", ".img",
}

ALLOWED_SAFE_EXTENSIONS = {
    ".pdf", ".txt", ".csv", ".json", ".md", ".xml", ".rtf",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp",
    ".mp3", ".wav", ".ogg", ".mp4", ".webm",
    ".zip", ".tar", ".gz",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}


def validate_download_filename(filename: str) -> tuple[bool, str, str]:
    """
    Sanitize and validate a download filename.
    Returns (is_safe, safe_basename, reason_if_blocked).
    """
    raw_name = os.path.basename((filename or "").strip())
    # Remove unsafe path/control characters
    safe_name = re.sub(r"[^A-Za-z0-9._ -]", "_", raw_name).strip(" .")
    if not safe_name:
        safe_name = "download.bin"

    ext = Path(safe_name).suffix.lower()
    if ext in DANGEROUS_EXTENSIONS:
        return False, safe_name, f"Blocked potentially dangerous file type ({ext})"

    if ext and ext not in ALLOWED_SAFE_EXTENSIONS:
        return False, safe_name, f"File extension ({ext}) is not in the allowed safe download list"

    if not ext:
        return False, safe_name, "Files without an allowed extension cannot be downloaded"

    return True, safe_name, ""


@dataclass
class StoredDownload:
    download_id: str
    room_code: str
    owner_username: str
    filename: str
    content_type: str
    size: int
    file_path: Path
    created_at: float


class DownloadStore:
    """Manages temporary opaque downloads with size limits and automatic expiry."""

    def __init__(self, max_bytes: int = 26214400, ttl_seconds: int = 300):
        self.max_bytes = max_bytes
        self.ttl_seconds = ttl_seconds
        self.base_dir = Path(tempfile.gettempdir()) / "syncstream_browser_downloads"
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._items: dict[str, StoredDownload] = {}

    def register_file(
        self,
        temp_path: Path,
        room_code: str,
        owner_username: str,
        safe_filename: str,
    ) -> tuple[StoredDownload | None, str]:
        if not temp_path.exists():
            return None, "Downloaded file was not saved"

        size = temp_path.stat().st_size
        if size > self.max_bytes:
            self._safe_unlink(temp_path)
            max_mb = round(self.max_bytes / (1024 * 1024), 1)
            return None, f"File exceeds maximum allowed size ({max_mb} MB)"

        download_id = uuid.uuid4().hex
        final_path = self.base_dir / f"{download_id}.dat"
        temp_path.replace(final_path)

        content_type, _ = mimetypes.guess_type(safe_filename)
        item = StoredDownload(
            download_id=download_id,
            room_code=room_code,
            owner_username=owner_username,
            filename=safe_filename,
            content_type=content_type or "application/octet-stream",
            size=size,
            file_path=final_path,
            created_at=time.time(),
        )
        self._items[download_id] = item
        return item, ""

    def pop_for_transfer(self, download_id: str, room_code: str, username: str) -> StoredDownload | None:
        self.cleanup_expired()
        item = self._items.get(download_id)
        if not item:
            return None
        if item.room_code != room_code or item.owner_username != username:
            return None
        return self._items.pop(download_id, None)

    def delete_file(self, path: Path) -> None:
        self._safe_unlink(path)

    def cleanup_expired(self) -> int:
        now = time.time()
        expired = [k for k, v in self._items.items() if now - v.created_at > self.ttl_seconds]
        for k in expired:
            item = self._items.pop(k, None)
            if item:
                self._safe_unlink(item.file_path)
        return len(expired)

    def cleanup_all(self) -> None:
        for k in list(self._items.keys()):
            item = self._items.pop(k, None)
            if item:
                self._safe_unlink(item.file_path)

    @staticmethod
    def _safe_unlink(path: Path) -> None:
        try:
            if path.exists():
                path.unlink()
        except Exception:
            pass
