import asyncio
import http.server
import socketserver
import sys
import threading
from pathlib import Path

import pytest

WORKER_DIR = Path(__file__).resolve().parents[1]
if str(WORKER_DIR) not in sys.path:
    sys.path.insert(0, str(WORKER_DIR))

from download_guard import DownloadStore, validate_download_filename
from filter_engine import FilterEngine
from ssrf_guard import normalize_user_input_to_url, sanitize_history_url, validate_navigation_url
from browser_manager import BrowserWorkerManager, resolve_chrome_executable


def test_ssrf_guard_blocks_unsafe_schemes_and_internal_targets():
    unsafe_urls = [
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "javascript:alert(1)",
        "chrome://settings",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/file.txt",
        "http://127.0.0.1:8080/api/rooms",
        "http://localhost:8090/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/admin",
        "http://192.168.1.1/",
        "http://172.16.0.5/",
        "http://[::1]:8080/",
        "http://metadata.google.internal/",
        "https://user:secret@example.com/",
    ]
    for url in unsafe_urls:
        allowed, _, reason = validate_navigation_url(url, resolve_dns=False)
        assert not allowed, f"Expected {url} to be blocked, got allowed"
        assert reason

    # Safe public IP / URL passes scheme & IP check (DNS skipped in offline unit test)
    ok, clean, _ = validate_navigation_url("https://example.com/path?q=sync", resolve_dns=False)
    assert ok and clean == "https://example.com/path?q=sync"

    # URL vs Google Search normalization (no DuckDuckGo/Bing/Yahoo)
    assert normalize_user_input_to_url("") == "https://www.google.com/"
    assert normalize_user_input_to_url("youtube.com") == "https://youtube.com"
    assert normalize_user_input_to_url("google.com") == "https://google.com"
    assert normalize_user_input_to_url("facebook.com") == "https://facebook.com"
    assert normalize_user_input_to_url("best gaming laptops") == "https://www.google.com/search?q=best+gaming+laptops"
    assert normalize_user_input_to_url("Python tutorials") == "https://www.google.com/search?q=Python+tutorials"
    assert normalize_user_input_to_url("weather today") == "https://www.google.com/search?q=weather+today"
    unicode_q = normalize_user_input_to_url("C++ & Rust café 日本語")
    assert unicode_q.startswith("https://www.google.com/search?q=")
    assert "duckduckgo" not in unicode_q and "bing.com" not in unicode_q
    assert normalize_user_input_to_url("file:///etc/passwd") == "file:///etc/passwd"


def test_history_url_sanitization_strips_tokens_and_fragments():
    raw = "https://user:pass@example.com/watch?room=abc&token=jwt123&password=secret#frag"
    cleaned = sanitize_history_url(raw)
    assert "user:pass" not in cleaned
    assert "#frag" not in cleaned
    assert "jwt123" not in cleaned
    assert "secret" not in cleaned
    assert "room=abc" in cleaned


def test_filter_engine_blocks_ads_and_trackers_best_effort():
    engine = FilterEngine()
    assert engine.evaluate("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "script", "https://example.com")[0] == "block_ad"
    assert engine.evaluate("https://www.google-analytics.com/analytics.js", "script", "https://example.com")[0] == "block_tracker"
    assert engine.evaluate("https://example.com/assets/app.js", "script", "https://example.com")[0] == "allow"

    # Relaxed compatibility allows first-party scripts even if path matches pattern
    assert engine.evaluate(
        "https://example.com/track.js",
        "script",
        "https://example.com",
        compatibility_mode="relaxed",
    )[0] == "allow"


def test_download_guard_validation_size_and_opaque_cleanup(tmp_path):
    for bad in ["malware.exe", "script.ps1", "run.bat", "installer.msi", "payload.sh", "noext"]:
        ok, _, reason = validate_download_filename(bad)
        assert not ok, f"Expected {bad} to be rejected"
        assert reason

    for good in ["notes.txt", "report.pdf", "photo.png", "archive.zip"]:
        ok, _, _ = validate_download_filename(good)
        assert ok, f"Expected {good} to be allowed"

    store = DownloadStore(max_bytes=64, ttl_seconds=60)
    big_file = tmp_path / "big.txt"
    big_file.write_bytes(b"A" * 128)
    item, err = store.register_file(big_file, "ROOM1", "alice", "big.txt")
    assert item is None and "exceeds" in err

    small_file = tmp_path / "small.txt"
    small_file.write_bytes(b"hello syncstream")
    item, err = store.register_file(small_file, "ROOM1", "alice", "small.txt")
    assert item is not None and err == ""
    # Different user cannot pop someone else's download
    assert store.pop_for_transfer(item.download_id, "ROOM1", "bob") is None
    popped = store.pop_for_transfer(item.download_id, "ROOM1", "alice")
    assert popped is not None
    store.delete_file(popped.file_path)
    assert not popped.file_path.exists()


@pytest.mark.asyncio
async def test_playwright_real_browser_multitab_isolation_ssrf_and_downloads(tmp_path):
    """
    End-to-end Playwright + Chromium verification using a local HTTP fixture server.
    First verifies default SSRF protection blocks 127.0.0.1, then tests multi-tab,
    viewport screencast frames, input typing/clicking, Shared vs Private context isolation,
    popup blocking, and download permissions against local test pages.
    """
    # 1. Verify default SSRF guard blocks localhost inside real Google Chrome BrowserWorkerManager
    chrome_exe = resolve_chrome_executable()
    assert "chrome.exe" in chrome_exe.lower()

    strict_mgr = BrowserWorkerManager(default_new_tab_url="about:blank")
    await strict_mgr.start()
    try:
        sess = await strict_mgr.get_or_create_session("SSRF1", "host1")
        assert strict_mgr.browser_name == "Google Chrome"
        assert strict_mgr.resolved_executable == chrome_exe
        res = await strict_mgr.navigate_tab(sess, None, "http://127.0.0.1:8080/health", actor="host1")
        assert res["ok"] is False
        assert "Blocked" in res["error"]
    finally:
        await strict_mgr.stop()

    # 2. Spin up local HTTP test server for real Chromium interaction tests
    dl_dir = tmp_path / "srv"
    dl_dir.mkdir()
    (dl_dir / "page1.html").write_text(
        """<!doctype html><html><head><title>Test Page One</title></head>
        <body>
          <h1>SyncStream Test One</h1>
          <input id="box" type="text" />
          <button id="btn" onclick="document.getElementById('out').innerText='clicked:' + document.getElementById('box').value">Go</button>
          <div id="out">idle</div>
          <a id="dl-ok" href="/sample.txt" download="sample.txt">Download TXT</a>
          <a id="dl-bad" href="/evil.exe" download="evil.exe">Download EXE</a>
          <button id="pop" onclick="window.open('/page2.html', '_blank')">Pop</button>
          <script src="https://doubleclick.net/ad.js"></script>
        </body></html>""",
        encoding="utf-8",
    )
    (dl_dir / "page2.html").write_text(
        "<!doctype html><html><head><title>Test Page Two</title></head><body><h1>Page Two</h1></body></html>",
        encoding="utf-8",
    )
    (dl_dir / "login.html").write_text(
        """<!doctype html><html><head><title>Login Fixture</title></head>
        <body>
          <div id="who">anon</div>
          <button id="setcookie" onclick="document.cookie='session_user=alice_secret; path=/'; document.getElementById('who').innerText=document.cookie;">Login</button>
          <script>document.getElementById('who').innerText = document.cookie || 'anon';</script>
        </body></html>""",
        encoding="utf-8",
    )
    (dl_dir / "sample.txt").write_text("safe download content", encoding="utf-8")
    (dl_dir / "evil.exe").write_bytes(b"MZfakeexe")

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(dl_dir), **kwargs)
        def log_message(self, format, *args):
            pass

    httpd = socketserver.TCPServer(("127.0.0.1", 0), QuietHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    # Patch ssrf_guard for this isolated local fixture port ONLY so Chromium can browse test HTML
    import browser_manager as bm_mod
    orig_validate = bm_mod.validate_navigation_url

    def test_fixture_validate(raw_url, allow_about_blank=False, resolve_dns=True, extra_blocked_hosts=None):
        if raw_url.startswith(f"http://127.0.0.1:{port}/"):
            return True, raw_url, ""
        return orig_validate(raw_url, allow_about_blank, resolve_dns, extra_blocked_hosts)

    bm_mod.validate_navigation_url = test_fixture_validate

    events: list[dict] = []
    allowed_downloaders = {"host1"}

    async def perm_check(room_code: str, actor: str) -> bool:
        return actor in allowed_downloaders

    mgr = BrowserWorkerManager(max_tabs_per_room=3, default_new_tab_url="about:blank")
    mgr._permission_checker = perm_check

    async def collect(ev: dict):
        events.append(ev)

    mgr.set_event_callback(collect)
    await mgr.start()

    try:
        # Shared session: multi-tab, navigation, frames, input, popup block, ad block
        shared = await mgr.get_or_create_session("ROOMX", "host1", is_private=False)
        t1 = shared.active_tab_id
        res1 = await mgr.navigate_tab(shared, t1, f"http://127.0.0.1:{port}/page1.html?token=secret123", actor="host1")
        assert res1["ok"] is True
        assert res1["title"] == "Test Page One"

        # Verify JPEG frame captured and ad request blocked
        assert any(e["type"] == "FRAME" and len(e["data"]) > 100 for e in events)
        assert shared.ads_blocked >= 1
        assert await shared.tabs[t1].page.locator("#syncstream-cosmetic-filter").count() == 1

        # Resize action updates viewport dimensions cleanly for Focus Mode
        await mgr.execute_action(shared, "host1", {"action": "resize", "width": 1440, "height": 840})
        assert shared.viewport_width == 1440 and shared.viewport_height == 840

        # Verify sanitized shared history stripped token
        assert len(shared.history) == 1
        assert "secret123" not in shared.history[0]["url"]
        assert "token=%5BREDACTED%5D" in shared.history[0]["url"]

        # Create second tab & switch back and forth
        res_t2 = await mgr.execute_action(shared, "host1", {"action": "new_tab", "url": f"http://127.0.0.1:{port}/page2.html"})
        t2 = res_t2["tabId"]
        assert len(shared.tab_order) == 2
        assert shared.active_tab_id == t2
        await mgr.execute_action(shared, "host1", {"action": "switch_tab", "tabId": t1})
        assert shared.active_tab_id == t1

        # Click input box, type text, click Go button, verify DOM updated inside Chromium
        page1 = shared.tabs[t1].page
        box_bbox = await page1.locator("#box").bounding_box()
        btn_bbox = await page1.locator("#btn").bounding_box()
        await mgr.execute_action(shared, "host1", {"action": "click", "x": box_bbox["x"] + 5, "y": box_bbox["y"] + 5})
        await mgr.execute_action(shared, "host1", {"action": "type_text", "text": "hello"})
        await mgr.execute_action(shared, "host1", {"action": "click", "x": btn_bbox["x"] + 5, "y": btn_bbox["y"] + 5})
        assert await page1.locator("#out").inner_text() == "clicked:hello"

        # Trigger window.open popup -> blocked by popup blocker
        pop_bbox = await page1.locator("#pop").bounding_box()
        await mgr.execute_action(shared, "host1", {"action": "click", "x": pop_bbox["x"] + 5, "y": pop_bbox["y"] + 5})
        await asyncio.sleep(0.3)
        assert shared.popups_blocked >= 1
        assert len(shared.tab_order) == 2

        # Download permission enforcement + dangerous extension blocking
        dl_ok_box = await page1.locator("#dl-ok").bounding_box()
        await mgr.execute_action(shared, "host1", {"action": "click", "x": dl_ok_box["x"] + 5, "y": dl_ok_box["y"] + 5})
        await asyncio.sleep(0.4)
        ready_dl = [e for e in events if e.get("type") == "DOWNLOAD_EVENT" and e.get("status") == "ready"]
        assert len(ready_dl) == 1 and ready_dl[0]["filename"] == "sample.txt"

        # Unauthorized viewer download blocked
        dl_bad_box = await page1.locator("#dl-bad").bounding_box()
        await mgr.execute_action(shared, "viewer1", {"action": "click", "x": dl_ok_box["x"] + 5, "y": dl_ok_box["y"] + 5})
        await asyncio.sleep(0.3)
        assert any(e.get("type") == "DOWNLOAD_EVENT" and e.get("status") == "blocked" for e in events)

        # Dangerous .exe download rejected even for authorized host
        await mgr.execute_action(shared, "host1", {"action": "click", "x": dl_bad_box["x"] + 5, "y": dl_bad_box["y"] + 5})
        await asyncio.sleep(0.3)
        assert any(e.get("type") == "DOWNLOAD_EVENT" and e.get("status") == "rejected" for e in events)

        # Shared Login vs Private Login cookie isolation
        await mgr.set_policy(shared, {"sharedLoginEnabled": True})
        await mgr.navigate_tab(shared, t1, f"http://127.0.0.1:{port}/login.html", actor="host1")
        login_btn = await page1.locator("#setcookie").bounding_box()
        await mgr.execute_action(shared, "host1", {"action": "click", "x": login_btn["x"] + 5, "y": login_btn["y"] + 5})
        assert "alice_secret" in await page1.locator("#who").inner_text()

        # Private context for viewer1 MUST NOT see shared cookie, and private history must not leak to shared.history
        priv_v1 = await mgr.get_or_create_session("ROOMX", "host1", is_private=True, username="viewer1")
        await mgr.navigate_tab(priv_v1, priv_v1.active_tab_id, f"http://127.0.0.1:{port}/login.html", actor="viewer1")
        assert await priv_v1.tabs[priv_v1.active_tab_id].page.locator("#who").inner_text() == "anon"
        assert all("login.html" not in h["url"] or h["navigatedBy"] == "host1" for h in shared.history)

        # Disabling Shared Login wipes shared cookies
        await mgr.set_policy(shared, {"sharedLoginEnabled": False})
        await mgr.navigate_tab(shared, t1, f"http://127.0.0.1:{port}/login.html", actor="host1")
        assert await page1.locator("#who").inner_text() == "anon"

        # Clear shared history
        await mgr.clear_history(shared)
        assert shared.history == []

    finally:
        bm_mod.validate_navigation_url = orig_validate
        await mgr.stop()
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.asyncio
async def test_real_google_chrome_google_search_youtube_and_new_tab():
    """
    Verify real Google Chrome Stable launches with an isolated profile,
    default new tab opens https://www.google.com/, Google Search works for
    'Python programming', direct URL 'youtube.com' navigates to YouTube,
    and multiple new tabs all open Google.
    """
    import os
    import psutil

    mgr = BrowserWorkerManager(max_tabs_per_room=4)
    await mgr.start()
    try:
        sess = await mgr.get_or_create_session("CHROME1", "host1", is_private=False)
        assert mgr.browser_name == "Google Chrome"
        assert "chrome.exe" in mgr.resolved_executable.lower()
        assert mgr.browser_version

        # Verify actual child OS process is Google Chrome with isolated profile (not personal Chrome profile)
        personal_chrome_dir = os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data").lower()
        proc = psutil.Process()
        chrome_children = [c for c in proc.children(recursive=True) if "chrome" in c.name().lower()]
        assert len(chrome_children) >= 1
        assert any("program files\\google\\chrome\\application\\chrome.exe" in (c.exe() or "").lower() for c in chrome_children)
        for child in chrome_children:
            cmd = " ".join(child.cmdline()).lower()
            assert personal_chrome_dir not in cmd, "Must never touch personal Chrome profile!"

        # Initial tab must open Google
        t1 = sess.active_tab_id
        assert "google.com" in sess.tabs[t1].url

        # Search for 'Python programming' through address bar -> Google Search results
        search_res = await mgr.navigate_tab(sess, t1, "Python programming", actor="host1")
        assert search_res["ok"] is True
        assert "google.com/search" in sess.tabs[t1].url
        assert "Python" in sess.tabs[t1].url or "python" in sess.tabs[t1].url.lower()

        # Open a second tab via new_tab action -> must also open Google
        new_tab_res = await mgr.execute_action(sess, "host1", {"action": "new_tab"})
        t2 = new_tab_res["tabId"]
        assert len(sess.tab_order) == 2
        assert sess.active_tab_id == t2
        assert "google.com" in sess.tabs[t2].url

        # Direct URL navigation for youtube.com
        yt_res = await mgr.navigate_tab(sess, t2, "youtube.com", actor="host1")
        assert yt_res["ok"] is True
        assert "youtube.com" in sess.tabs[t2].url.lower()

        # Switch back to Tab 1 (Google Search)
        await mgr.execute_action(sess, "host1", {"action": "switch_tab", "tabId": t1})
        assert sess.active_tab_id == t1
        assert "google.com/search" in sess.tabs[t1].url
    finally:
        await mgr.stop()


def test_filter_engine_independent_toggles_allowlist_and_youtube_rules():
    engine = FilterEngine(auto_update=False)

    # Separate Ad Blocking vs Tracker Protection toggles
    ad_url = "https://googleads.g.doubleclick.net/pagead/id"
    tracker_url = "https://www.google-analytics.com/g/collect?v=2"
    assert engine.evaluate(ad_url, "xhr", "https://www.youtube.com/", ad_blocking_enabled=True, tracker_protection_enabled=False)[0] == "block_ad"
    assert engine.evaluate(tracker_url, "xhr", "https://www.youtube.com/", ad_blocking_enabled=True, tracker_protection_enabled=False)[0] == "allow"
    assert engine.evaluate(ad_url, "xhr", "https://www.youtube.com/", ad_blocking_enabled=False, tracker_protection_enabled=True)[0] == "allow"
    assert engine.evaluate(tracker_url, "xhr", "https://www.youtube.com/", ad_blocking_enabled=False, tracker_protection_enabled=True)[0] == "block_tracker"

    # YouTube ad endpoints blocked while playback/SABR/attestation/CDN/auth endpoints stay allowed
    assert engine.evaluate("https://imasdk.googleapis.com/js/sdkloader/ima3.js", "script", "https://www.youtube.com/")[0] == "block_ad"
    assert engine.evaluate("https://www.youtube.com/api/stats/ads?ns=yt", "xhr", "https://www.youtube.com/")[0] == "block_ad"
    assert engine.evaluate("https://static.doubleclick.net/pagead/ad.js", "script", "https://www.youtube.com/")[0] == "block_ad"
    assert engine.evaluate("https://tpc.googlesyndication.com/pagead/js/lidar.js", "script", "https://www.youtube.com/")[0] == "block_ad"
    assert engine.evaluate("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://www.youtube.com/youtubei/v1/player/ad_break", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://www.youtube.com/youtubei/v1/log_event?alt=json", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://www.youtube.com/api/stats/atr?ns=yt", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://www.youtube.com/api/stats/playback?ns=yt", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://www.youtube.com/ptracking?html5=1", "fetch", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://static.doubleclick.net/instream/ad_status.js", "script", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://tpc.googlesyndication.com/sodar/56-y-0RG.js", "script", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://pagead2.googlesyndication.com/bg/Z4x1aK_test.js", "script", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://ep1.adtrafficquality.google/getconfig/sodar", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://jnn-pa.googleapis.com/$rpc/google.internal.waa.v1.Waa/Create", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://csi.gstatic.com/csi", "xhr", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://rr1---sn-abc.googlevideo.com/videoplayback?id=123", "media", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", "image", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://accounts.google.com/ServiceLogin", "script", "https://www.youtube.com/")[0] == "allow"
    assert engine.evaluate("https://js.stripe.com/v3/", "script", "https://shop.example.com/")[0] == "allow"

    # Cosmetic CSS targets YouTube ad slots on youtube.com only
    yt_css = engine.get_cosmetic_css("www.youtube.com")
    other_css = engine.get_cosmetic_css("en.wikipedia.org")
    assert "ytd-ad-slot-renderer" in yt_css
    assert "ytd-ad-slot-renderer" not in other_css


def test_filter_engine_abp_parser_and_compiled_cache(tmp_path):
    from filter_engine import parse_filter_lines

    sample_lines = [
        "! Title: Test List",
        "||adnet.example^",
        "||thirdparty-only.example^$third-party",
        "@@||safe-cdn.example^",
        "0.0.0.0 hosts-ad.example",
        "example.com##.cosmetic-rule-ignored",
        "/sponsored_ads/",
    ]
    parsed = parse_filter_lines(sample_lines)
    assert "adnet.example" in parsed["domains"]
    assert "hosts-ad.example" in parsed["domains"]
    assert "thirdparty-only.example" in parsed["third_party_domains"]
    assert "safe-cdn.example" in parsed["exceptions"]
    assert "/sponsored_ads/" in parsed["patterns"]

    # Compiled cache persists across reload without re-downloading
    filters_dir = tmp_path / "filters"
    filters_dir.mkdir()
    cache_dir = filters_dir / "cache"
    cache_dir.mkdir()
    import json, time as time_mod
    (cache_dir / "compiled_rules.json").write_text(
        json.dumps({
            "updated_at": time_mod.time(),
            "ad_domains": ["cached-ad.example"],
            "ad_third_party_domains": ["tp-ad.example"],
            "tracker_domains": ["cached-tracker.example"],
            "tracker_third_party_domains": [],
            "allow_domains": ["safe.example"],
            "ad_patterns": ["/custom_ad_path/"],
            "tracker_patterns": [],
        }),
        encoding="utf-8",
    )

    eng = FilterEngine(filters_dir=str(filters_dir), auto_update=True, cache_ttl_seconds=86400)
    assert not eng.is_cache_stale()
    assert eng.evaluate("https://sub.cached-ad.example/banner.js", "script", "https://news.example/")[0] == "block_ad"
    assert eng.evaluate("https://tp-ad.example/x.js", "script", "https://news.example/")[0] == "block_ad"
    assert eng.evaluate("https://tp-ad.example/x.js", "script", "https://tp-ad.example/")[0] == "allow"
    assert eng.evaluate("https://cached-tracker.example/p.js", "script", "https://news.example/")[0] == "block_tracker"
    assert eng.evaluate("https://safe.example/app.js", "script", "https://news.example/")[0] == "allow"


@pytest.mark.asyncio
async def test_playwright_audio_capture_tab_gating_and_cleanup(tmp_path):
    import math
    import struct
    import wave
    import browser_manager as bm_mod

    srv_dir = tmp_path / "audio_srv"
    srv_dir.mkdir()
    wav_path = srv_dir / "tone.wav"
    sr = 48000
    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        frames = bytearray()
        for i in range(sr * 2):
            val = int(18000 * math.sin(2 * math.pi * 440 * i / sr))
            frames.extend(struct.pack("<hh", val, val))
        wf.writeframes(bytes(frames))

    (srv_dir / "play.html").write_text(
        """<!doctype html><html><body>
        <video id="v" src="/tone.wav" loop></video>
        <button id="go" onclick="document.getElementById('v').play()">Go</button>
        </body></html>""",
        encoding="utf-8",
    )
    (srv_dir / "silent.html").write_text("<!doctype html><html><body><h1>Silent</h1></body></html>", encoding="utf-8")

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(srv_dir), **kwargs)
        def log_message(self, format, *args):
            pass

    httpd = socketserver.TCPServer(("127.0.0.1", 0), QuietHandler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    orig_validate = bm_mod.validate_navigation_url
    bm_mod.validate_navigation_url = (
        lambda u, allow_about_blank=False, resolve_dns=True, extra_blocked_hosts=None: (True, u, "")
        if u.startswith(f"http://127.0.0.1:{port}/")
        else orig_validate(u, allow_about_blank, resolve_dns, extra_blocked_hosts)
    )

    audio_events: list[tuple[dict, bytes]] = []

    async def on_audio(meta: dict, data: bytes):
        audio_events.append((meta, data))

    mgr = BrowserWorkerManager(max_tabs_per_room=3, default_new_tab_url="about:blank", filter_auto_update=False)
    mgr.set_audio_callback(on_audio)
    await mgr.start()
    try:
        sess = await mgr.get_or_create_session("AUDROOM", "host1", is_private=False)
        t1 = sess.active_tab_id
        await mgr.navigate_tab(sess, t1, f"http://127.0.0.1:{port}/play.html", actor="host1")
        btn = await sess.tabs[t1].page.locator("#go").bounding_box()
        await mgr.execute_action(sess, "host1", {"action": "click", "x": btn["x"] + 5, "y": btn["y"] + 5})
        await asyncio.sleep(1.2)

        non_silent = [(m, d) for m, d in audio_events if not m.get("reset") and len(d) > 8]
        assert len(non_silent) >= 5, f"Expected live Opus packets, got {len(non_silent)} (total={len(audio_events)})"
        assert all(m["roomCode"] == "AUDROOM" and m["tabId"] == t1 and not m["isPrivate"] for m, _ in non_silent)

        # Switching to a second silent tab emits a reset packet and suppresses background tab audio
        res_t2 = await mgr.execute_action(sess, "host1", {"action": "new_tab", "url": f"http://127.0.0.1:{port}/silent.html"})
        t2 = res_t2["tabId"]
        assert any(m.get("reset") is True and m["tabId"] == t2 for m, _ in audio_events)
        count_before = len(audio_events)
        await asyncio.sleep(0.6)
        # Background tab 1 must not emit packets while tab 2 is active
        bg_packets = [m for m, _ in audio_events[count_before:] if not m.get("reset") and m["tabId"] == t1]
        assert bg_packets == []
    finally:
        bm_mod.validate_navigation_url = orig_validate
        await mgr.stop()
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.asyncio
async def test_downstream_paced_frame_ack_timeout_and_disconnect():
    import time as time_mod
    import worker_app

    class SlowFakeWS:
        def __init__(self, delay_s: float = 0.0, fail_on_send: bool = False):
            self.delay_s = delay_s
            self.fail_on_send = fail_on_send
            self.sent: list[str] = []

        async def send_text(self, txt: str):
            if self.delay_s > 0:
                await asyncio.sleep(self.delay_s)
            if self.fail_on_send:
                raise ConnectionError("ws dropped")
            self.sent.append(txt)

    orig_timeout = worker_app.FRAME_SEND_ACK_TIMEOUT_S
    orig_clients = set(worker_app.internal_ws_clients)
    worker_app.internal_ws_clients.clear()
    try:
        # 1. With no clients, broadcast_worker_event returns immediately without deadlock
        t0 = time_mod.perf_counter()
        await worker_app.broadcast_worker_event({"type": "FRAME", "sessionKey": "shared:R0", "data": "abc"})
        assert (time_mod.perf_counter() - t0) < 0.05

        # 2. Normal/moderately slow WS send finishes before timeout (waits for actual send_text completion)
        #    while STATE/CURSOR/ACTION_ACK control events do not wait on frame pacing
        worker_app.FRAME_SEND_ACK_TIMEOUT_S = 0.14
        ws_mod = SlowFakeWS(delay_s=0.05)
        c_mod = worker_app._InternalWSClient(ws_mod)
        c_mod.start()
        worker_app.internal_ws_clients.add(c_mod)
        try:
            t_ctrl = time_mod.perf_counter()
            await worker_app.broadcast_worker_event({"type": "CURSOR", "sessionKey": "shared:R1", "cursor": "pointer"})
            assert (time_mod.perf_counter() - t_ctrl) < 0.02

            t1 = time_mod.perf_counter()
            await worker_app.broadcast_worker_event({"type": "FRAME", "sessionKey": "shared:R1", "data": "frame1"})
            dt = time_mod.perf_counter() - t1
            assert dt >= 0.04 and dt < 0.13
            assert len(ws_mod.sent) == 2
        finally:
            worker_app.internal_ws_clients.discard(c_mod)
            await c_mod.stop()

        # 3. Very slow WS send bounds waiting cleanly at FRAME_SEND_ACK_TIMEOUT_S
        ws_slow = SlowFakeWS(delay_s=0.30)
        c_slow = worker_app._InternalWSClient(ws_slow)
        c_slow.start()
        worker_app.internal_ws_clients.add(c_slow)
        try:
            to_before = worker_app._frame_ack_timeouts
            t2 = time_mod.perf_counter()
            await worker_app.broadcast_worker_event({"type": "FRAME", "sessionKey": "shared:R2", "data": "frame2"})
            dt2 = time_mod.perf_counter() - t2
            assert 0.11 <= dt2 < 0.25
            assert worker_app._frame_ack_timeouts == to_before + 1
        finally:
            worker_app.internal_ws_clients.discard(c_slow)
            await c_slow.stop()

        # 4. Disconnecting / failing WS unblocks waiter immediately instead of waiting for full timeout
        ws_fail = SlowFakeWS(delay_s=0.01, fail_on_send=True)
        c_fail = worker_app._InternalWSClient(ws_fail)
        c_fail.start()
        worker_app.internal_ws_clients.add(c_fail)
        t3 = time_mod.perf_counter()
        await worker_app.broadcast_worker_event({"type": "FRAME", "sessionKey": "shared:R3", "data": "frame3"})
        dt3 = time_mod.perf_counter() - t3
        assert dt3 < 0.08
        await c_fail.stop()
    finally:
        worker_app.FRAME_SEND_ACK_TIMEOUT_S = orig_timeout
        worker_app.internal_ws_clients.clear()
        worker_app.internal_ws_clients.update(orig_clients)


@pytest.mark.asyncio
async def test_binary_video_frame_encoder_and_paced_send():
    import struct
    import worker_app

    # Validation checks on encoder
    assert worker_app.encode_binary_video_frame({"type": "FRAME", "roomCode": "R1", "tabId": "t1", "data": b""}) is None
    assert worker_app.encode_binary_video_frame({"type": "FRAME", "roomCode": "", "tabId": "t1", "data": b"123"}) is None
    too_big = b"\x00" * (worker_app._VIDEO_FRAME_MAX_BYTES + 1)
    assert worker_app.encode_binary_video_frame({"type": "FRAME", "roomCode": "R1", "tabId": "t1", "data": too_big}) is None

    class DualFakeWS:
        def __init__(self):
            self.sent_bytes: list[bytes] = []
            self.sent_text: list[str] = []

        async def send_bytes(self, data: bytes):
            await asyncio.sleep(0.02)
            self.sent_bytes.append(data)

        async def send_text(self, txt: str):
            self.sent_text.append(txt)

    orig_clients = set(worker_app.internal_ws_clients)
    worker_app.internal_ws_clients.clear()
    ws = DualFakeWS()
    client = worker_app._InternalWSClient(ws)
    client.start()
    worker_app.internal_ws_clients.add(client)
    try:
        jpeg_raw = b"\xff\xd8\xff\xe0BINARYJPEGDATA\xff\xd9"
        await worker_app.broadcast_worker_event({
            "type": "FRAME",
            "sessionKey": "shared:R9",
            "roomCode": "R9",
            "isPrivate": False,
            "ownerUsername": "",
            "tabId": "tab-2",
            "format": "jpeg",
            "width": 960,
            "height": 540,
            "timestampMs": 4567.5,
            "data": jpeg_raw,
        })
        assert len(ws.sent_bytes) == 1
        assert len(ws.sent_text) == 0
        pkt = ws.sent_bytes[0]
        magic, ver, flags, w, h, ts, plen, rlen, olen, tablen = struct.unpack_from("!2sBBHHdIBBB", pkt, 0)
        assert magic == b"SV" and ver == 1 and flags == 0
        assert w == 960 and h == 540 and ts == 4567.5 and plen == len(jpeg_raw)
        off = 23
        assert pkt[off : off + rlen] == b"R9"
        assert pkt[off + rlen + olen : off + rlen + olen + tablen] == b"tab-2"
        assert pkt[off + rlen + olen + tablen :] == jpeg_raw
    finally:
        worker_app.internal_ws_clients.discard(client)
        await client.stop()
        worker_app.internal_ws_clients.clear()
        worker_app.internal_ws_clients.update(orig_clients)


@pytest.mark.asyncio
async def test_dedicated_internal_video_ws_dedup_fallback_and_paced_ack():
    import struct
    from fastapi.testclient import TestClient
    import worker_app

    # 1. Secret check on /internal/video
    with TestClient(worker_app.app) as client:
        rejected = False
        try:
            with client.websocket_connect("/internal/video", headers={"x-worker-secret": "wrong"}):
                pass
        except Exception:
            rejected = True
        assert rejected

    # 2. Dedup + control separation + fallback when /internal/video disconnects
    class DualFakeWS:
        def __init__(self):
            self.sent_bytes: list[bytes] = []
            self.sent_text: list[str] = []

        async def send_bytes(self, data: bytes):
            self.sent_bytes.append(data)

        async def send_text(self, txt: str):
            self.sent_text.append(txt)

    orig_ev = set(worker_app.internal_ws_clients)
    orig_vid = set(worker_app.internal_video_clients)
    worker_app.internal_ws_clients.clear()
    worker_app.internal_video_clients.clear()

    ev_ws = DualFakeWS()
    vid_ws = DualFakeWS()
    c_ev = worker_app._InternalWSClient(ev_ws, client_set=worker_app.internal_ws_clients)
    c_vid = worker_app._InternalWSClient(vid_ws, client_set=worker_app.internal_video_clients)
    c_ev.start()
    c_vid.start()
    worker_app.internal_ws_clients.add(c_ev)
    worker_app.internal_video_clients.add(c_vid)

    try:
        frame_payload = {
            "type": "FRAME",
            "sessionKey": "shared:R10",
            "roomCode": "R10",
            "isPrivate": False,
            "ownerUsername": "",
            "tabId": "tab-1",
            "format": "jpeg",
            "width": 960,
            "height": 540,
            "timestampMs": 100.5,
            "data": b"\xff\xd8FRAME_VID",
        }
        # While /internal/video is connected, FRAME goes ONLY to vid_ws and CONTROL goes ONLY to ev_ws
        await worker_app.broadcast_worker_event(frame_payload)
        await worker_app.broadcast_worker_event({"type": "CURSOR", "sessionKey": "shared:R10", "cursor": "pointer"})
        await asyncio.sleep(0.02)
        assert len(vid_ws.sent_bytes) == 1
        assert len(ev_ws.sent_bytes) == 0
        assert len(ev_ws.sent_text) == 1 and "CURSOR" in ev_ws.sent_text[0]

        # When /internal/video disconnects, FRAME falls back seamlessly to /internal/events
        worker_app.internal_video_clients.discard(c_vid)
        await c_vid.stop()
        await worker_app.broadcast_worker_event(frame_payload)
        await asyncio.sleep(0.02)
        assert len(ev_ws.sent_bytes) == 1
        assert struct.unpack_from("!2s", ev_ws.sent_bytes[0], 0)[0] == b"SV"
    finally:
        worker_app.internal_ws_clients.discard(c_ev)
        await c_ev.stop()
        worker_app.internal_ws_clients.clear()
        worker_app.internal_video_clients.clear()
        worker_app.internal_ws_clients.update(orig_ev)
        worker_app.internal_video_clients.update(orig_vid)


def test_internal_events_ws_mouse_move_coalescing_no_ack_and_click_ordering():
    import asyncio
    import json
    from fastapi.testclient import TestClient
    import worker_app

    executed: list[dict] = []
    orig_exec = worker_app.manager.execute_action
    orig_sessions = dict(worker_app.manager.sessions)

    async def fake_exec(session, actor: str, payload: dict):
        executed.append(dict(payload))
        # Tiny pause on first action so subsequent burst queues cleanly for coalescing
        if len(executed) == 1:
            await asyncio.sleep(0.06)
        if payload.get("action") == "bad_action":
            raise ValueError("forced test error")
        return {"ok": True}

    worker_app.manager.execute_action = fake_exec
    try:
        with TestClient(worker_app.app) as client:
            worker_app.manager.sessions["shared:COAL1"] = object()
            try:
                with client.websocket_connect(
                    "/internal/events",
                    headers={"x-worker-secret": worker_app.WORKER_SECRET},
                ) as ws:
                    base = {
                        "type": "ACTION",
                        "roomCode": "COAL1",
                        "hostUsername": "h",
                        "isPrivate": False,
                        "username": "",
                        "actor": "h",
                    }
                    ws.send_text(json.dumps({**base, "actionId": "a1", "payload": {"action": "click", "x": 10, "y": 10}}))
                    ws.send_text(json.dumps({**base, "actionId": "m1", "noAck": True, "payload": {"action": "mouse_move", "x": 20, "y": 20}}))
                    ws.send_text(json.dumps({**base, "actionId": "m2", "noAck": True, "payload": {"action": "mouse_move", "x": 40, "y": 40}}))
                    ws.send_text(json.dumps({**base, "actionId": "m3", "noAck": True, "payload": {"action": "mouse_move", "x": 60, "y": 60}}))
                    ws.send_text(json.dumps({**base, "actionId": "k1", "payload": {"action": "key_press", "key": "Enter"}}))
                    ws.send_text(json.dumps({**base, "actionId": "err1", "noAck": True, "payload": {"action": "bad_action"}}))

                    acks = []
                    for _ in range(3):
                        acks.append(json.loads(ws.receive_text()))

                    assert [a["actionId"] for a in acks] == ["a1", "k1", "err1"]
                    assert acks[0]["ok"] is True and isinstance(acks[0].get("execMs"), float)
                    assert acks[1]["ok"] is True
                    assert acks[2]["ok"] is False and acks[2]["status"] == 400
            finally:
                worker_app.manager.sessions.pop("shared:COAL1", None)

        # Executed sequence preserves strict ordering and drops outdated intermediate moves (m1, m2)
        assert executed[0]["action"] == "click"
        assert executed[-2]["action"] == "key_press"
        assert executed[-1]["action"] == "bad_action"
        moves = [e for e in executed if e["action"] == "mouse_move"]
        assert len(moves) >= 1 and moves[-1] == {"action": "mouse_move", "x": 60, "y": 60}
        assert len(moves) < 3
    finally:
        worker_app.manager.execute_action = orig_exec
        worker_app.manager.sessions.clear()
        worker_app.manager.sessions.update(orig_sessions)


def test_stage_b_delta_state_stats_tab_and_history_dedup():
    import asyncio
    from types import SimpleNamespace
    import browser_manager as bm_mod

    emitted: list[dict] = []

    async def capture_emit(payload: dict):
        emitted.append(payload)

    mgr = bm_mod.BrowserWorkerManager(prewarm_browser=False)
    mgr.set_event_callback(capture_emit)

    tab = bm_mod.TabState(tab_id="tab-1", page=SimpleNamespace(), title="Google", url="https://google.com", loading=True)
    sess = bm_mod.BrowserSessionState(
        session_key="shared:STGB",
        room_code="STGB",
        is_private=False,
        owner_username="host",
        context=SimpleNamespace(),
        tabs={"tab-1": tab},
        tab_order=["tab-1"],
        active_tab_id="tab-1",
        history=[{"id": "h1", "url": "https://old.example"}] * 50,
    )

    async def run_delta():
        # Identical TAB_UPDATE emitted once; duplicate call suppressed
        await mgr._emit_tab_update(sess)
        await mgr._emit_tab_update(sess)
        tab_msgs = [m for m in emitted if m["type"] == "TAB_UPDATE"]
        assert len(tab_msgs) == 1
        assert "history" not in tab_msgs[0]

        # Blocked stats emit compact STATS_UPDATE without 50-item history
        sess.ads_blocked += 3
        await mgr._emit_stats_update(sess)
        await mgr._emit_stats_update(sess)  # duplicate suppressed
        stat_msgs = [m for m in emitted if m["type"] == "STATS_UPDATE"]
        assert len(stat_msgs) == 1
        assert stat_msgs[0]["stats"]["adsBlocked"] == 3
        assert "history" not in stat_msgs[0]

        # History entry sends incremental single entry rather than full history array
        await mgr._emit_history_entry(sess, {"id": "h2", "url": "https://new.example"})
        hist_msgs = [m for m in emitted if m["type"] == "HISTORY_ENTRY"]
        assert len(hist_msgs) == 1 and hist_msgs[0]["entry"]["id"] == "h2"

    asyncio.run(run_delta())


def test_stage_c_webp_default_and_overlapped_cdp_ack_pacing():
    import asyncio
    import base64
    from types import SimpleNamespace
    import browser_manager as bm_mod

    mgr_default = bm_mod.BrowserWorkerManager(prewarm_browser=False)
    assert mgr_default.screencast_format == "webp"
    assert mgr_default.screencast_every_nth_frame == 1
    assert mgr_default.screencast_quality == 46

    mgr_fallback = bm_mod.BrowserWorkerManager(prewarm_browser=False, screencast_format="invalid_fmt")
    assert mgr_fallback.screencast_format == "jpeg"

    async def run_overlap_check():
        mgr = bm_mod.BrowserWorkerManager(prewarm_browser=False)
        emits_started = asyncio.Event()
        release_emit = asyncio.Event()
        acked_sids: list[int] = []
        emitted_formats: list[str] = []

        async def slow_emit(payload: dict):
            if payload.get("type") == "FRAME":
                emitted_formats.append(payload.get("format", ""))
                emits_started.set()
                await release_emit.wait()

        class FakeCdp:
            async def send(self, method: str, params: dict):
                if method == "Page.screencastFrameAck":
                    acked_sids.append(params["sessionId"])

        tab = bm_mod.TabState(tab_id="t1", page=SimpleNamespace(), cdp=FakeCdp())
        sess = bm_mod.BrowserSessionState(
            session_key="shared:STGC",
            room_code="STGC",
            is_private=False,
            owner_username="host",
            context=SimpleNamespace(),
            tabs={"t1": tab},
            tab_order=["t1"],
            active_tab_id="t1",
        )
        mgr.set_event_callback(slow_emit)
        sess._frame_task = asyncio.create_task(mgr._session_frame_loop(sess))
        try:
            b64 = base64.b64encode(b"RIFF....WEBP").decode("ascii")
            sess._pending_frame = ("t1", 101, b64, 1234.5, "webp", 960, 540)
            sess._frame_event.set()
            await asyncio.wait_for(emits_started.wait(), timeout=1.0)
            # CDP frame ack must fire while WS _emit is still in flight (overlapped pacing)
            for _ in range(20):
                if 101 in acked_sids:
                    break
                await asyncio.sleep(0.01)
            assert acked_sids == [101]
            assert emitted_formats == ["webp"]
            assert sess._emit_in_flight_task is not None and not sess._emit_in_flight_task.done()
        finally:
            release_emit.set()
            sess._closing = True
            if sess._frame_task:
                sess._frame_task.cancel()
                try:
                    await sess._frame_task
                except asyncio.CancelledError:
                    pass
            if sess._emit_in_flight_task:
                sess._emit_in_flight_task.cancel()
                try:
                    await sess._emit_in_flight_task
                except asyncio.CancelledError:
                    pass

    asyncio.run(run_overlap_check())


def test_stage_d_nonblocking_navigation_and_cancel_mid_load(tmp_path):
    import http.server
    import time
    import browser_manager as bm_mod

    class ConcurrentHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/slow"):
                time.sleep(2.5)
            html = (
                "<!doctype html><html><head><title>Fast</title></head>"
                "<body><button id='b' onclick='window.__clicks=(window.__clicks||0)+1'>Go</button>"
                "<input id='inp' style='width:120px;height:24px'/></body></html>"
            ).encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
            except Exception:
                pass

        def log_message(self, format, *args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ConcurrentHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    orig_validate = bm_mod.validate_navigation_url

    def allow_local(raw_url, allow_about_blank=False, resolve_dns=True, extra_blocked_hosts=None):
        if raw_url.startswith(f"http://127.0.0.1:{port}/"):
            return True, raw_url, ""
        return orig_validate(raw_url, allow_about_blank, resolve_dns, extra_blocked_hosts)

    bm_mod.validate_navigation_url = allow_local

    async def run_concurrent():
        mgr = bm_mod.BrowserWorkerManager(max_tabs_per_room=3, default_new_tab_url="about:blank")
        await mgr.start()
        try:
            sess = await mgr.get_or_create_session("STGD", "host1", is_private=False)
            t1 = sess.active_tab_id
            res_fast = await mgr.execute_action(sess, "host1", {"action": "navigate", "tabId": t1, "url": f"http://127.0.0.1:{port}/fast"})
            assert res_fast["ok"] is True

            # Create tab 2 and immediately switch back to tab 1 while triggering slow nav on tab 2
            res_t2 = await mgr.execute_action(sess, "host1", {"action": "new_tab", "url": "about:blank"})
            t2 = res_t2["tabId"]
            await mgr.execute_action(sess, "host1", {"action": "switch_tab", "tabId": t1})

            slow_task = asyncio.create_task(
                mgr.execute_action(sess, "host1", {"action": "navigate", "tabId": t2, "url": f"http://127.0.0.1:{port}/slow"})
            )
            await asyncio.sleep(0.15)
            assert not slow_task.done()

            # Concurrent pointer/keyboard/wheel actions on active tab must NOT block behind slow nav!
            t0 = time.perf_counter()
            btn_box = await sess.tabs[t1].page.locator("#b").bounding_box()
            await mgr.execute_action(sess, "host1", {"action": "click", "x": btn_box["x"] + 5, "y": btn_box["y"] + 5})
            await mgr.execute_action(sess, "host1", {"action": "wheel", "deltaX": 0, "deltaY": 60})
            await mgr.execute_action(sess, "host1", {"action": "type_text", "text": "ok"})
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 800.0, f"Concurrent inputs blocked behind slow nav: {elapsed_ms:.1f}ms"
            assert await sess.tabs[t1].page.evaluate("() => window.__clicks") == 1

            # Closing tab 2 mid-navigation cleanly cancels its navigation task without hanging or crashing
            close_res = await mgr.execute_action(sess, "host1", {"action": "close_tab", "tabId": t2})
            assert close_res["ok"] is True
            slow_res = await asyncio.wait_for(slow_task, timeout=1.5)
            assert slow_res["ok"] is False
            await mgr.close_session(sess.session_key)
        finally:
            await mgr.stop()

    try:
        asyncio.run(run_concurrent())
    finally:
        bm_mod.validate_navigation_url = orig_validate
        httpd.shutdown()


def test_adaptive_screencast_tier_and_capture_timestamp():
    import asyncio
    import time
    from types import SimpleNamespace
    import browser_manager as bm_mod

    async def run_adapt():
        mgr = bm_mod.BrowserWorkerManager(prewarm_browser=False)
        cdp_calls: list[tuple[str, dict]] = []
        handlers: dict[str, object] = {}

        class FakeCdp:
            def on(self, event: str, cb):
                handlers[event] = cb

            async def send(self, method: str, params: dict | None = None):
                cdp_calls.append((method, dict(params or {})))

        class FakeContext:
            async def new_cdp_session(self, page):
                return FakeCdp()

        tab = bm_mod.TabState(tab_id="t1", page=SimpleNamespace(), cdp=None)
        sess = bm_mod.BrowserSessionState(
            session_key="shared:ADPT",
            room_code="ADPT",
            is_private=False,
            owner_username="host",
            context=FakeContext(),
            tabs={"t1": tab},
            tab_order=["t1"],
            active_tab_id="t1",
            viewport_width=1280,
            viewport_height=720,
        )
        mgr.sessions[sess.session_key] = sess

        # Verify tier ladder math keeps viewport decoupling intact (even aspect-preserving dimensions)
        assert mgr._compute_tier_params(sess, 0) == (1280, 720, 46, 1, "webp")
        assert mgr._compute_tier_params(sess, 1) == (960, 540, 46, 1, "webp")
        assert mgr._compute_tier_params(sess, 2) == (852, 480, 40, 1, "webp")
        assert mgr._compute_tier_params(sess, 3) == (852, 480, 35, 2, "webp")

        await mgr._start_screencast(sess, tab)
        assert (sess._capture_width, sess._capture_height, sess._capture_quality) == (960, 540, 46)
        assert "Page.screencastFrame" in handlers

        # Hint maxWidth=854 should step capture tier down to Tier 2 (852x480) without touching viewport_width
        mgr.update_adapt_hint(
            room_code="ADPT",
            is_private=False,
            hint={"maxWidth": 854, "decodeAvgMs": 12.0, "droppedRate": 0, "beDroppedDelta": 0},
        )
        sess._adapt_last_check_at = 0.0
        await mgr._maybe_adjust_screencast(sess)

        assert sess._adapt_tier == 2
        assert sess.viewport_width == 1280
        assert sess.viewport_height == 720
        assert (sess._capture_width, sess._capture_height, sess._capture_quality) == (852, 480, 40)
        assert any(
            m == "Page.startScreencast" and p.get("maxWidth") == 852 and p.get("maxHeight") == 480
            for m, p in cdp_calls
        )

        # Verify on_frame preserves pre-encode monotonic capture timestamp from CDP metadata
        on_frame = handlers["Page.screencastFrame"]
        t_wall = time.time() - 0.080
        on_frame({"data": "Ukkt", "sessionId": 501, "metadata": {"timestamp": t_wall}})
        first_ts = sess._pending_frame[3]
        sess._pending_frame = None
        await asyncio.sleep(0.060)
        on_frame({"data": "Ukkt", "sessionId": 502, "metadata": {"timestamp": t_wall + 0.050}})
        second_ts = sess._pending_frame[3]
        assert second_ts > first_ts
        assert 30.0 <= (second_ts - first_ts) <= 75.0

    asyncio.run(run_adapt())
