import asyncio
import base64
import logging
import os
import shutil
import time
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable, Optional
from urllib.parse import urlparse

import psutil
from playwright.async_api import (
    async_playwright,
    Browser,
    BrowserContext,
    CDPSession,
    Download,
    Page,
    Playwright,
    Route,
)

from download_guard import DownloadStore, validate_download_filename
from filter_engine import FilterEngine
from ssrf_guard import (
    DEFAULT_GOOGLE_HOME_URL,
    normalize_user_input_to_url,
    sanitize_history_url,
    validate_navigation_url,
)

logger = logging.getLogger("syncstream.worker.manager")


def resolve_chrome_executable(explicit_path: str = "") -> str:
    """
    Locate the official Google Chrome Stable executable without falling back
    to Chromium, Edge, or any other browser.
    """
    if explicit_path:
        if os.path.isfile(explicit_path):
            return explicit_path
        raise RuntimeError(f"Configured CHROME_EXECUTABLE_PATH does not exist: {explicit_path}")

    candidates: list[str] = []
    if os.name == "nt":
        candidates.extend([
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        ])
    else:
        for cmd in ("google-chrome-stable", "google-chrome"):
            found = shutil.which(cmd)
            if found:
                candidates.append(found)

    for path in candidates:
        if path and os.path.isfile(path):
            return path

    raise RuntimeError(
        "Official Google Chrome Stable executable was not found. "
        "Install Google Chrome Stable or set CHROME_EXECUTABLE_PATH. "
        "Fallback to Chromium/Edge is disabled."
    )


_AUDIO_CAPTURE_INIT_SCRIPT = r"""
(() => {
  if (window.__ssAudioInit) return;
  window.__ssAudioInit = true;
  window.__ssAudioEnabled = true;

  let capCtx = null;
  let mixDest = null;
  let started = false;
  let encoder = null;
  let reader = null;
  let seq = 0;
  let baseAudioUs = null;
  let silentStreak = 0;
  let scratchBuf = new Uint8Array(512);
  const tappedEls = new WeakSet();
  const wiredEls = new WeakMap();
  const hookedCtxs = new WeakMap();

  function u8ToB64(u8) {
    const len = u8.length;
    if (len <= 8192) {
      return btoa(String.fromCharCode.apply(null, u8));
    }
    let s = '';
    for (let i = 0; i < len; i += 8192) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192));
    }
    return btoa(s);
  }

  window.__ssSetAudioEnabled = (enabled) => {
    window.__ssAudioEnabled = Boolean(enabled);
    if (window.__ssAudioEnabled) {
      silentStreak = 0;
    }
  };

  window.__ssStopAudio = () => {
    window.__ssAudioEnabled = false;
    silentStreak = 0;
    try { reader?.cancel(); } catch {}
    reader = null;
    try {
      if (encoder && encoder.state !== 'closed') encoder.close();
    } catch {}
    encoder = null;
    try { capCtx?.close(); } catch {}
    capCtx = null;
    mixDest = null;
    started = false;
  };

  async function ensurePipeline() {
    if (window.__ssAudioEnabled === false) return;
    if (!capCtx) {
      capCtx = new AudioContext({ sampleRate: 48000, latencyHint: 'interactive' });
      mixDest = capCtx.createMediaStreamDestination();
    }
    if (capCtx.state === 'suspended') {
      await capCtx.resume().catch(() => {});
    }
    if (started) return;
    started = true;
    silentStreak = 0;
    const track = mixDest.stream.getAudioTracks()[0];
    if (!track || typeof MediaStreamTrackProcessor !== 'function' || typeof AudioEncoder !== 'function') {
      return;
    }

    encoder = new AudioEncoder({
      output: (chunk) => {
        if (window.__ssAudioEnabled === false) return;
        const n = chunk.byteLength;
        if (!n) return;
        if (n <= 4) {
          silentStreak++;
          if (silentStreak > 2) return;
        } else {
          silentStreak = 0;
        }
        if (n > scratchBuf.length) {
          scratchBuf = new Uint8Array(Math.max(n, scratchBuf.length * 2));
        }
        const buf = scratchBuf.subarray(0, n);
        chunk.copyTo(buf);
        if (baseAudioUs === null) {
          baseAudioUs = chunk.timestamp;
        }
        const relMs = Math.max(0, Math.round((chunk.timestamp - baseAudioUs) / 1000));
        if (typeof window.__ssPushAudioChunk === 'function') {
          window.__ssPushAudioChunk(seq++, relMs, u8ToB64(buf)).catch(() => {});
        }
      },
      error: () => {
        try { reader?.cancel(); } catch {}
        reader = null;
        encoder = null;
        started = false;
        setTimeout(() => {
          if (window.__ssAudioEnabled !== false) ensurePipeline().catch(() => {});
        }, 200);
      },
    });
    encoder.configure({
      codec: 'opus',
      sampleRate: 48000,
      numberOfChannels: 2,
      bitrate: 64000,
      opus: { frameDuration: 20000, application: 'audio' },
    });

    const proc = new MediaStreamTrackProcessor({ track });
    reader = proc.readable.getReader();
    (async () => {
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done || !value) break;
          try {
            if (window.__ssAudioEnabled !== false && encoder && encoder.state === 'configured') {
              encoder.encode(value);
            }
          } finally {
            value.close();
          }
        }
      } catch {}
    })();
  }

  function cleanupMedia(el) {
    const prev = wiredEls.get(el);
    if (prev) {
      try { prev.node.disconnect(); } catch {}
      wiredEls.delete(el);
    }
  }

  function tapMedia(el) {
    if (!el) return;
    const attach = async () => {
      if (capCtx && capCtx.state === 'suspended') {
        await capCtx.resume().catch(() => {});
      }
      if (wiredEls.has(el)) return;
      if (el.paused || el.readyState < 2) return;
      try {
        await ensurePipeline();
        if (!capCtx || !mixDest || typeof el.captureStream !== 'function' || wiredEls.has(el)) return;
        const st = el.captureStream();
        const wire = () => {
          if (wiredEls.has(el)) return true;
          const tracks = st.getAudioTracks();
          if (!tracks.length) return false;
          const src = capCtx.createMediaStreamSource(st);
          src.connect(mixDest);
          wiredEls.set(el, { stream: st, node: src });
          return true;
        };
        if (!wire()) {
          st.addEventListener('addtrack', wire, { once: true });
        }
      } catch {}
    };
    if (!tappedEls.has(el)) {
      tappedEls.add(el);
      el.addEventListener('playing', attach);
      el.addEventListener('emptied', () => cleanupMedia(el));
    }
    if (!el.paused && el.readyState >= 3) attach();
  }

  const origPlay = HTMLMediaElement.prototype.play;
  HTMLMediaElement.prototype.play = function(...args) {
    tapMedia(this);
    return origPlay.apply(this, args);
  };

  document.addEventListener('playing', (e) => {
    if (e.target instanceof HTMLMediaElement) {
      tapMedia(e.target);
    }
  }, true);

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('video, audio').forEach(tapMedia);
  }, { once: true });

  const origConnect = AudioNode.prototype.connect;
  AudioNode.prototype.connect = function(dest, ...rest) {
    const out = origConnect.call(this, dest, ...rest);
    try {
      if (dest && dest.context && dest === dest.context.destination && this.context !== capCtx) {
        ensurePipeline().then(() => {
          if (!capCtx || !mixDest) return;
          let d = hookedCtxs.get(dest.context);
          if (!d) {
            d = dest.context.createMediaStreamDestination();
            hookedCtxs.set(dest.context, d);
            capCtx.createMediaStreamSource(d.stream).connect(mixDest);
          }
          origConnect.call(this, d);
        });
      }
    } catch {}
    return out;
  };
})();
"""


_YOUTUBE_RECOVERY_INIT_SCRIPT = r"""
(() => {
  const host = (location.hostname || '').toLowerCase();
  if (!(host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtu.be')) {
    return;
  }
  if (window.__ssYtRecoveryInit) return;
  window.__ssYtRecoveryInit = true;

  let inPageRecoveryCount = 0;
  let lastRecoveryAttemptTs = 0;
  let lastHdHintVid = '';
  let timerId = null;

  const ensureHdQuality = (vid) => {
    if (!vid || lastHdHintVid === vid) return;
    try {
      const mp = document.getElementById('movie_player');
      if (!mp || typeof mp.getPlaybackQuality !== 'function' || typeof mp.setPlaybackQualityRange !== 'function') {
        return;
      }
      const curQ = mp.getPlaybackQuality();
      const levels = typeof mp.getAvailableQualityLevels === 'function' ? mp.getAvailableQualityLevels() : [];
      if (levels && (levels.includes('hd1080') || levels.includes('hd720'))) {
        if (!curQ || curQ === 'tiny' || curQ === 'small' || curQ === 'medium' || curQ === 'large' || curQ === 'auto') {
          const maxQ = levels.includes('hd1080') ? 'hd1080' : 'hd720';
          const minQ = levels.includes('hd720') ? 'hd720' : maxQ;
          mp.setPlaybackQualityRange(minQ, maxQ);
        }
        lastHdHintVid = vid;
      }
    } catch {}
  };

  const isTransientErrorText = (txt) => {
    const t = (txt || '').toLowerCase();
    if (!t) return false;
    if (
      t.includes('unavailable') ||
      t.includes('private') ||
      t.includes('sign in') ||
      t.includes('members-only') ||
      t.includes('removed') ||
      t.includes('not available in your country') ||
      t.includes('confirm your age')
    ) {
      return false;
    }
    return t.includes('something went wrong') || t.includes('refresh or try again') || t.includes('an error occurred');
  };

  const getVideoId = () => {
    try {
      const sp = new URLSearchParams(location.search);
      const v = sp.get('v');
      if (v) return v;
      const m = location.pathname.match(/\/shorts\/([^/?]+)/);
      if (m) return m[1];
    } catch {}
    return '';
  };

  const checkRecovery = () => {
    timerId = null;
    const v = document.querySelector('video');
    const vid = getVideoId();

    if (vid) {
      ensureHdQuality(vid);
    }

    // If video is playing cleanly, reset recovery counters
    if (v && !v.paused && v.currentTime > 1.0 && vid) {
      inPageRecoveryCount = 0;
      try {
        sessionStorage.removeItem('ss_yt_reload_' + vid);
      } catch {}
      return;
    }

    const errEl = document.querySelector('yt-player-error-message-renderer, .ytp-error, #error-screen');
    if (!errEl || errEl.offsetParent === null) return;
    const txt = (errEl.innerText || '').trim();
    if (!isTransientErrorText(txt) || !vid) return;

    const now = Date.now();
    // Allow at least 5s between recovery attempts to give buffering time to succeed
    if (now - lastRecoveryAttemptTs < 5000) {
      return;
    }
    lastRecoveryAttemptTs = now;

    // Step 1: In-page player recovery without reloading page
    if (inPageRecoveryCount < 2) {
      inPageRecoveryCount++;
      // Try clicking YouTube player's built-in retry button if present
      const retryBtn = errEl.querySelector('button, [role="button"]') ||
                       document.querySelector('.ytp-error-content button, yt-player-error-message-renderer button');
      if (retryBtn && typeof retryBtn.click === 'function') {
        try {
          retryBtn.click();
          return;
        } catch {}
      }

      // Try player API reload/play
      try {
        const mp = document.getElementById('movie_player');
        if (mp) {
          if (typeof mp.playVideo === 'function' && v && v.paused) {
            mp.playVideo();
          }
          if (typeof mp.loadVideoById === 'function') {
            const cur = typeof mp.getCurrentTime === 'function' ? mp.getCurrentTime() : 0;
            mp.loadVideoById(vid, cur > 1 ? cur : 0);
            return;
          }
        }
      } catch {}
    }

    // Step 2: Bounded max-1 reload per videoId only after in-page recovery fails
    const key = 'ss_yt_reload_' + vid;
    try {
      if (sessionStorage.getItem(key) === '1') return;
      sessionStorage.setItem(key, '1');
      location.reload();
    } catch {}
  };

  const scheduleCheck = () => {
    const vid = getVideoId();
    if (vid && lastHdHintVid !== vid) {
      ensureHdQuality(vid);
    }
    if (timerId) return;
    timerId = setTimeout(checkRecovery, 2500);
  };

  const startObserver = () => {
    if (!document.documentElement) return;
    const obs = new MutationObserver(() => scheduleCheck());
    obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true });
    scheduleCheck();
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startObserver, { once: true });
  } else {
    startObserver();
  }
})();
"""


_LINK_TARGET_INIT_SCRIPT = r"""
(() => {
  if (window.__ssLinkTargetInit) return;
  window.__ssLinkTargetInit = true;
  document.addEventListener('click', (ev) => {
    const el = ev.target && typeof ev.target.closest === 'function' ? ev.target : null;
    const anchor = el ? el.closest('a[href][target]') : null;
    if (!anchor) return;
    const t = (anchor.getAttribute('target') || '').trim().toLowerCase();
    const href = anchor.getAttribute('href') || '';
    if (t && t !== '_self' && !href.startsWith('javascript:')) {
      anchor.setAttribute('target', '_self');
    }
  }, true);
})();
"""


_YOUTUBE_ADBLOCK_INIT_SCRIPT = r"""
(() => {
  const host = (location.hostname || '').toLowerCase();
  if (!(host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtu.be')) {
    return;
  }
  if (window.__ssYtAdblockInit) return;
  window.__ssYtAdblockInit = true;
  if (typeof window.__ssAdBlockEnabled === 'undefined') {
    window.__ssAdBlockEnabled = true;
  }
  window.__ssSetAdBlockEnabled = (enabled) => {
    window.__ssAdBlockEnabled = Boolean(enabled);
  };

  let lastStatTs = 0;
  function notifyBlocked() {
    const now = Date.now();
    if (now - lastStatTs < 1000) return;
    lastStatTs = now;
    if (typeof window.__ssReportAdBlocked === 'function') {
      window.__ssReportAdBlocked().catch(() => {});
    }
  }

  function stripYouTubeAds(obj, depth = 0) {
    if (!obj || typeof obj !== 'object' || depth > 5) return obj;
    if (Array.isArray(obj)) {
      for (let i = 0; i < obj.length && i < 30; i++) {
        stripYouTubeAds(obj[i], depth + 1);
      }
      return obj;
    }
    let stripped = false;
    if (Array.isArray(obj.adPlacements) && obj.adPlacements.length > 0) {
      obj.adPlacements = [];
      stripped = true;
    }
    if (Array.isArray(obj.playerAds) && obj.playerAds.length > 0) {
      obj.playerAds = [];
      stripped = true;
    }
    if (Array.isArray(obj.adSlots) && obj.adSlots.length > 0) {
      obj.adSlots = [];
      stripped = true;
    }
    if ('adBreakHeartbeatParams' in obj) {
      delete obj.adBreakHeartbeatParams;
      stripped = true;
    }
    if (obj.playerResponse && typeof obj.playerResponse === 'object') {
      stripYouTubeAds(obj.playerResponse, depth + 1);
    }
    if (obj.watchNextResponse && typeof obj.watchNextResponse === 'object') {
      stripYouTubeAds(obj.watchNextResponse, depth + 1);
    }
    if (obj.response && typeof obj.response === 'object') {
      stripYouTubeAds(obj.response, depth + 1);
    }
    if (stripped) notifyBlocked();
    return obj;
  }

  // Hook JSON.parse for /youtubei/v1/player, /youtubei/v1/next, and ad_break payloads
  const origParse = JSON.parse;
  JSON.parse = function(text, reviver) {
    const res = origParse.call(this, text, reviver);
    if (window.__ssAdBlockEnabled !== false && res && typeof res === 'object') {
      stripYouTubeAds(res);
    }
    return res;
  };

  // Hook fetch() directly on YouTube innertube player/ad endpoints so text() / arrayBuffer() reads are also sanitized
  if (typeof window.fetch === 'function') {
    const origFetch = window.fetch;
    window.fetch = async function(input, init) {
      const resp = await origFetch.apply(this, arguments);
      if (window.__ssAdBlockEnabled === false) return resp;
      try {
        const reqUrl = (typeof input === 'string' ? input : (input && input.url)) || resp.url || '';
        if (
          reqUrl.includes('/youtubei/v1/player') ||
          reqUrl.includes('/youtubei/v1/next') ||
          reqUrl.includes('/get_midroll_info')
        ) {
          const clone = resp.clone();
          const txt = await clone.text();
          if (txt && (txt.includes('adPlacements') || txt.includes('playerAds') || txt.includes('adSlots'))) {
            const parsed = origParse.call(JSON, txt);
            stripYouTubeAds(parsed);
            const headers = new Headers(resp.headers);
            headers.delete('content-length');
            headers.delete('content-encoding');
            return new Response(JSON.stringify(parsed), {
              status: resp.status,
              statusText: resp.statusText,
              headers,
            });
          }
        }
      } catch {}
      return resp;
    };
  }

  // Hook fetch().json() as fallback
  if (typeof Response === 'function' && Response.prototype && typeof Response.prototype.json === 'function') {
    const origRespJson = Response.prototype.json;
    Response.prototype.json = function(...args) {
      return origRespJson.apply(this, args).then((data) => {
        if (window.__ssAdBlockEnabled !== false && data && typeof data === 'object') {
          stripYouTubeAds(data);
        }
        return data;
      });
    };
  }

  // Intercept inline window.ytInitialPlayerResponse assignment
  try {
    let ytInitResp = window.ytInitialPlayerResponse;
    if (ytInitResp && window.__ssAdBlockEnabled !== false) {
      stripYouTubeAds(ytInitResp);
    }
    Object.defineProperty(window, 'ytInitialPlayerResponse', {
      configurable: true,
      enumerable: true,
      get() {
        return ytInitResp;
      },
      set(val) {
        if (window.__ssAdBlockEnabled !== false && val && typeof val === 'object') {
          stripYouTubeAds(val);
        }
        ytInitResp = val;
      },
    });
  } catch {}

  // Defense-in-depth: observe ALL .html5-video-player instances (avoiding #inline-preview-player shadowing #movie_player)
  const playerStates = new WeakMap();
  const observedPlayers = new WeakSet();

  function isPlayerShowingAd(player) {
    if (player.classList.contains('ad-showing') || player.classList.contains('ad-interrupting')) {
      return true;
    }
    return Boolean(
      player.querySelector(
        '.ytp-ad-player-overlay-layout, .ytp-ad-player-overlay, .ytp-ad-simple-ad-badge, .ytp-ad-preview-container, .ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern, yt-ad-player-overlay-view-model'
      )
    );
  }

  function handlePlayerAds(player) {
    if (window.__ssAdBlockEnabled === false || !player) return;
    const v = player.querySelector('video');
    if (!v) return;

    let st = playerStates.get(player);
    if (!st) {
      st = { inAd: false, savedMuted: false, savedRate: 1, timer: null };
      playerStates.set(player, st);
    }

    const adActive = isPlayerShowingAd(player);
    if (adActive) {
      if (!st.inAd) {
        st.inAd = true;
        st.savedMuted = v.muted;
        st.savedRate = v.playbackRate || 1;
        notifyBlocked();
      }
      v.muted = true;

      const skipBtn = player.querySelector(
        '.ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-ad-skip-button-slot button, button[id^="skip-button"]'
      );
      if (skipBtn && typeof skipBtn.click === 'function') {
        try { skipBtn.click(); } catch {}
      }

      if (isFinite(v.duration) && v.duration > 0.25 && v.currentTime < v.duration - 0.1) {
        try { v.currentTime = v.duration - 0.05; } catch {}
      }
      if (v.playbackRate < 16) {
        try { v.playbackRate = 16; } catch {}
      }

      if (!st.timer) {
        st.timer = setTimeout(() => {
          st.timer = null;
          handlePlayerAds(player);
        }, 80);
      }
    } else if (st.inAd) {
      st.inAd = false;
      if (st.timer) {
        clearTimeout(st.timer);
        st.timer = null;
      }
      try { v.muted = st.savedMuted; } catch {}
      try { v.playbackRate = st.savedRate || 1; } catch {}
    }
  }

  function ensurePlayerObserver() {
    const players = document.querySelectorAll('#movie_player, .html5-video-player');
    for (const player of players) {
      if (!observedPlayers.has(player)) {
        observedPlayers.add(player);
        const pObs = new MutationObserver(() => handlePlayerAds(player));
        pObs.observe(player, { attributes: true, attributeFilter: ['class'] });
        const adMod = player.querySelector('.ytp-ad-module');
        if (adMod) {
          const mObs = new MutationObserver(() => handlePlayerAds(player));
          mObs.observe(adMod, { childList: true, subtree: true });
        }
      }
      handlePlayerAds(player);
    }
  }

  for (const evt of ['yt-navigate-finish', 'yt-page-data-updated', 'yt-player-updated']) {
    document.addEventListener(evt, () => {
      ensurePlayerObserver();
    });
  }

  const startAdObs = () => {
    ensurePlayerObserver();
    if (!document.documentElement) return;
    const domObs = new MutationObserver(() => ensurePlayerObserver());
    domObs.observe(document.documentElement, { childList: true, subtree: true });
    setInterval(() => {
      const mp = document.getElementById('movie_player');
      if (mp && isPlayerShowingAd(mp)) {
        handlePlayerAds(mp);
      }
    }, 500);
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startAdObs, { once: true });
  } else {
    startAdObs();
  }
})();
"""


_CURSOR_TRACK_INIT_SCRIPT = r"""
(() => {
  if (window.__ssCursorInit) return;
  window.__ssCursorInit = true;

  const VALID_CURSORS = new Set([
    'default', 'pointer', 'text', 'move', 'grab', 'grabbing', 'not-allowed',
    'crosshair', 'wait', 'progress', 'help', 'zoom-in', 'zoom-out',
    'ns-resize', 'ew-resize', 'nesw-resize', 'nwse-resize',
    'col-resize', 'row-resize', 'n-resize', 's-resize', 'e-resize', 'w-resize',
    'all-scroll', 'cell', 'copy', 'alias', 'vertical-text', 'context-menu', 'no-drop'
  ]);
  const TEXT_INPUT_TYPES = new Set([
    '', 'text', 'search', 'url', 'email', 'password', 'tel', 'number'
  ]);

  let lastCursor = '';
  let lastRun = 0;

  function resolveCursor(e) {
    let el = (typeof e.composedPath === 'function' ? e.composedPath()[0] : null) || e.target;
    if (el && el.nodeType === 3) el = el.parentElement;
    if (!el || typeof el.tagName !== 'string') return 'default';

    let css = '';
    try {
      css = (window.getComputedStyle(el).cursor || '').trim().toLowerCase();
    } catch {
      return 'default';
    }
    if (css && css !== 'auto') {
      return VALID_CURSORS.has(css) ? css : 'default';
    }

    const tag = el.tagName.toUpperCase();
    if (tag === 'TEXTAREA' && !el.disabled) return 'text';
    if (tag === 'INPUT' && !el.disabled) {
      const t = (el.type || 'text').toLowerCase();
      if (TEXT_INPUT_TYPES.has(t)) return 'text';
    }
    if (el.isContentEditable) return 'text';

    try {
      if (el.closest('a[href], area[href]')) return 'pointer';
    } catch {}

    const TEXT_TAGS = new Set(['P', 'SPAN', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'LI', 'TD', 'TH', 'LABEL', 'CODE', 'PRE', 'STRONG', 'EM']);
    if (TEXT_TAGS.has(tag)) {
      try {
        if (!el.closest('button, [role="button"], video, audio, .html5-video-player')) {
          const fc = el.firstChild;
          if (fc && fc.nodeType === 3 && fc.nodeValue && fc.nodeValue.trim().length > 0) {
            return 'text';
          }
        }
      } catch {}
    }

    return 'default';
  }

  function reportFromEvent(e) {
    const now = performance.now();
    if (now - lastRun < 30) return;
    lastRun = now;
    const next = resolveCursor(e);
    if (next !== lastCursor) {
      lastCursor = next;
      if (typeof window.__ssReportCursor === 'function') {
        window.__ssReportCursor(next).catch(() => {});
      }
    }
  }

  document.addEventListener('mousemove', reportFromEvent, { capture: true, passive: true });
  document.addEventListener('mouseover', reportFromEvent, { capture: true, passive: true });
})();
"""


@dataclass
class TabState:
    tab_id: str
    page: Page
    title: str = "New Tab"
    url: str = "about:blank"
    loading: bool = False
    can_go_back: bool = False
    can_go_forward: bool = False
    error: Optional[str] = None
    cdp: Optional[CDPSession] = None
    screencasting: bool = False
    cursor: str = "default"
    _nav_history: list[str] = field(default_factory=lambda: ["about:blank"])
    _nav_index: int = 0
    _nav_task: Optional[asyncio.Task] = None
    _nav_seq: int = 0
    _closed: bool = False


@dataclass
class BrowserSessionState:
    session_key: str
    room_code: str
    is_private: bool
    owner_username: str  # host for shared, specific user for private
    context: BrowserContext
    tabs: dict[str, TabState] = field(default_factory=dict)
    tab_order: list[str] = field(default_factory=list)
    active_tab_id: Optional[str] = None
    ad_blocking_enabled: bool = True
    tracker_protection_enabled: bool = True
    popup_blocking_enabled: bool = True
    compatibility_mode: str = "standard"
    shared_login_enabled: bool = False
    ads_blocked: int = 0
    trackers_blocked: int = 0
    popups_blocked: int = 0
    history: list[dict] = field(default_factory=list)
    viewport_width: int = 1280
    viewport_height: int = 720
    last_activity: float = field(default_factory=time.time)
    last_actor: str = ""
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _allowing_explicit_tab: bool = False
    _screencast_active_tab: Optional[str] = None
    _closing: bool = False
    _pending_frame: Optional[tuple[str, int, str, float, str, int, int]] = None
    _frame_event: asyncio.Event = field(default_factory=asyncio.Event)
    _frame_task: Optional[asyncio.Task] = None
    _emit_in_flight_task: Optional[asyncio.Task] = None
    _last_frame_sig: Optional[tuple[str, int, int]] = None
    _last_stats_sig: Optional[tuple[int, int, int]] = None
    _last_tab_sig: Optional[tuple] = None
    _stats_emit_last_at: float = 0.0
    _stats_emit_task: Optional[asyncio.Task] = None
    _frames_emitted: int = 0
    _frames_dropped: int = 0
    _frames_deduped: int = 0
    _frame_bytes_emitted: int = 0
    _last_video_ts_ms: float = 0.0
    _last_accepted_cap_mono_ms: float = 0.0
    _capture_width: int = 960
    _capture_height: int = 540
    _capture_format: str = "webp"
    _capture_quality: int = 46
    _capture_every_nth: int = 1
    _adapt_tier: int = 1
    _adapt_last_check_at: float = 0.0
    _adapt_last_step_down_at: float = 0.0
    _adapt_hint: dict = field(default_factory=dict)
    _encode_ms_ema: float = 0.0
    _prev_dropped_snapshot: int = 0
    _prev_ack_timeout_snapshot: int = 0
    _audio_seq: int = 0
    _audio_base_mono_ms: Optional[float] = None
    _audio_last_rel_ms: int = 0
    _audio_last_ts_ms: float = 0.0
    _audio_silent_streak: int = 0
    _audio_packets_emitted: int = 0
    _audio_packets_dropped: int = 0


class BrowserWorkerManager:
    """
    Manages a single shared Google Chrome Stable browser instance with strictly isolated
    Playwright BrowserContexts per shared room and per private user session.
    """

    def __init__(
        self,
        max_active_rooms: int = 3,
        max_private_sessions: int = 4,
        max_tabs_per_room: int = 6,
        idle_timeout_seconds: int = 900,
        max_download_bytes: int = 26214400,
        download_ttl_seconds: int = 300,
        screencast_quality: int = 46,
        screencast_max_width: int = 960,
        screencast_max_height: int = 540,
        screencast_every_nth_frame: int = 1,
        screencast_format: str = "webp",
        extra_blocked_hosts: set[str] | None = None,
        browser_channel: str = "chrome",
        chrome_executable_path: str = "",
        default_new_tab_url: str = DEFAULT_GOOGLE_HOME_URL,
        filter_auto_update: Optional[bool] = None,
        prewarm_browser: bool = True,
        enable_audio_capture: bool = True,
    ):
        self.max_active_rooms = max_active_rooms
        self.max_private_sessions = max_private_sessions
        self.max_tabs_per_room = max_tabs_per_room
        self.idle_timeout_seconds = idle_timeout_seconds
        self.screencast_quality = screencast_quality
        self.screencast_max_width = screencast_max_width
        self.screencast_max_height = screencast_max_height
        self.screencast_every_nth_frame = max(1, int(screencast_every_nth_frame))
        self.screencast_format = screencast_format if screencast_format in ("jpeg", "webp") else "jpeg"
        self.extra_blocked_hosts = extra_blocked_hosts or set()
        self.browser_channel = browser_channel or "chrome"
        self.chrome_executable_path = chrome_executable_path
        self.default_new_tab_url = default_new_tab_url or DEFAULT_GOOGLE_HOME_URL
        self.prewarm_browser = bool(prewarm_browser)
        self.enable_audio_capture = bool(enable_audio_capture)
        self._uplink_stats_provider: Optional[Callable[[], tuple[float, int]]] = None
        self.browser_name = "Google Chrome"
        self.browser_version = ""
        self.resolved_executable = ""

        self.filter_engine = FilterEngine(auto_update=filter_auto_update)
        self.downloads = DownloadStore(
            max_bytes=max_download_bytes,
            ttl_seconds=download_ttl_seconds,
        )

        self._pw: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._launch_lock = asyncio.Lock()

        self.sessions: dict[str, BrowserSessionState] = {}
        self._event_callback: Optional[Callable[[dict], Awaitable[None]]] = None
        self._audio_callback: Optional[Callable[[dict, bytes], Awaitable[None]]] = None
        self._cleanup_task: Optional[asyncio.Task] = None
        self._filter_refresh_task: Optional[asyncio.Task] = None
        self._prewarm_task: Optional[asyncio.Task] = None
        self._permission_checker: Optional[Callable[[str, str], Awaitable[bool]]] = None

    def set_event_callback(self, cb: Callable[[dict], Awaitable[None]]) -> None:
        self._event_callback = cb

    def set_audio_callback(self, cb: Callable[[dict, bytes], Awaitable[None]]) -> None:
        self._audio_callback = cb

    async def _emit(self, payload: dict) -> None:
        if self._event_callback:
            try:
                await self._event_callback(payload)
            except Exception:
                pass

    async def _emit_audio(self, meta: dict, audio_bytes: bytes) -> None:
        if self._audio_callback:
            try:
                await self._audio_callback(meta, audio_bytes)
            except Exception:
                pass

    async def _prewarm_browser(self) -> None:
        try:
            await self._ensure_browser()
        except Exception:
            pass

    async def start(self) -> None:
        if self._cleanup_task is None:
            self._cleanup_task = asyncio.create_task(self._idle_cleanup_loop())
        if self.filter_engine.auto_update and self._filter_refresh_task is None:
            self._filter_refresh_task = asyncio.create_task(self.filter_engine.refresh_if_stale())
        if self.prewarm_browser and self._prewarm_task is None:
            self._prewarm_task = asyncio.create_task(self._prewarm_browser())

    async def stop(self) -> None:
        if self._prewarm_task:
            self._prewarm_task.cancel()
            try:
                await self._prewarm_task
            except asyncio.CancelledError:
                pass
            self._prewarm_task = None
        if self._filter_refresh_task:
            self._filter_refresh_task.cancel()
            try:
                await self._filter_refresh_task
            except asyncio.CancelledError:
                pass
            self._filter_refresh_task = None

        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass
            self._cleanup_task = None

        for key in list(self.sessions.keys()):
            await self.close_session(key)

        self.downloads.cleanup_all()

        if self._browser:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None

        if self._pw:
            try:
                await self._pw.stop()
            except Exception:
                pass
            self._pw = None

    async def _ensure_browser(self) -> Browser:
        async with self._launch_lock:
            if self._browser and self._browser.is_connected():
                return self._browser
            if self.browser_channel not in ("chrome", "chromium"):
                raise RuntimeError(
                    f"Unsupported browser channel '{self.browser_channel}'. Supported values are 'chrome' and 'chromium'."
                )
            chrome_exe = ""
            use_chrome_channel = False
            if self.browser_channel == "chrome":
                try:
                    chrome_exe = resolve_chrome_executable(self.chrome_executable_path)
                    use_chrome_channel = True
                except RuntimeError:
                    if self.chrome_executable_path:
                        raise
            if not self._pw:
                os.environ.setdefault("NODE_OPTIONS", "--max-old-space-size=128")
                if "PLAYWRIGHT_BROWSERS_PATH" not in os.environ and not use_chrome_channel:
                    try:
                        import playwright as _pw_pkg
                        _local_browsers = Path(_pw_pkg.__file__).resolve().parent / "driver" / "package" / ".local-browsers"
                        if _local_browsers.is_dir() and any(_local_browsers.iterdir()):
                            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "0"
                    except Exception:
                        pass
                self._pw = await async_playwright().start()
            # Launch Google Chrome Stable when installed, or fall back to Playwright Chromium
            # on native Python hosts (e.g. Render Python runtime without root/apt).
            launch_kwargs: dict = {
                "headless": True,
                "ignore_default_args": ["--enable-automation"],
                "args": [
                    "--mute-audio",
                    "--autoplay-policy=no-user-gesture-required",
                    "--disable-blink-features=AutomationControlled",
                    "--disable-dev-shm-usage",
                    "--disable-sync",
                    "--metrics-recording-only",
                    "--no-first-run",
                    "--disable-background-timer-throttling",
                    "--disable-backgrounding-occluded-windows",
                    "--disable-renderer-backgrounding",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-default-apps",
                    "--js-flags=--max-old-space-size=96",
                ],
            }
            if use_chrome_channel:
                launch_kwargs["channel"] = "chrome"
                if self.chrome_executable_path:
                    launch_kwargs["executable_path"] = chrome_exe
                self.browser_name = "Google Chrome"
            else:
                self.browser_name = "Playwright Chromium"
                chrome_exe = self._pw.chromium.executable_path

            self._browser = await self._pw.chromium.launch(**launch_kwargs)
            self.resolved_executable = chrome_exe
            self.browser_version = self._browser.version
            return self._browser

    async def _idle_cleanup_loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(30)
                self.downloads.cleanup_expired()
                now = time.time()
                stale = [
                    key
                    for key, sess in self.sessions.items()
                    if now - sess.last_activity > self.idle_timeout_seconds
                ]
                for key in stale:
                    sess = self.sessions.get(key)
                    await self.close_session(key)
                    if sess:
                        await self._emit({
                            "type": "SESSION_CLOSED",
                            "sessionKey": key,
                            "roomCode": sess.room_code,
                            "isPrivate": sess.is_private,
                            "ownerUsername": sess.owner_username,
                            "reason": "Session closed due to inactivity",
                        })
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    @staticmethod
    def make_session_key(room_code: str, is_private: bool = False, username: str = "") -> str:
        if is_private:
            return f"private:{room_code}:{username}"
        return f"shared:{room_code}"

    async def get_or_create_session(
        self,
        room_code: str,
        host_username: str,
        is_private: bool = False,
        username: str = "",
    ) -> BrowserSessionState:
        key = self.make_session_key(room_code, is_private=is_private, username=username)
        existing = self.sessions.get(key)
        if existing:
            existing.last_activity = time.time()
            return existing

        shared_count = sum(1 for s in self.sessions.values() if not s.is_private)
        private_count = sum(1 for s in self.sessions.values() if s.is_private)

        if not is_private and shared_count >= self.max_active_rooms:
            raise RuntimeError(
                f"Maximum active shared browser rooms ({self.max_active_rooms}) reached on local worker."
            )
        if is_private and private_count >= self.max_private_sessions:
            raise RuntimeError(
                f"Maximum concurrent private browser sessions ({self.max_private_sessions}) reached on local worker."
            )

        browser = await self._ensure_browser()
        major_ver = (self.browser_version.split(".")[0] if self.browser_version else "158")
        chrome_ua = (
            f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major_ver}.0.0.0 Safari/537.36"
        )
        context = await browser.new_context(
            viewport={"width": self.screencast_max_width, "height": self.screencast_max_height},
            user_agent=chrome_ua,
            locale="en-US",
            accept_downloads=True,
            ignore_https_errors=False,
            java_script_enabled=True,
        )

        session = BrowserSessionState(
            session_key=key,
            room_code=room_code,
            is_private=is_private,
            owner_username=username if is_private else host_username,
            context=context,
            viewport_width=self.screencast_max_width,
            viewport_height=self.screencast_max_height,
            _capture_width=self.screencast_max_width,
            _capture_height=self.screencast_max_height,
            _capture_format=self.screencast_format,
            _capture_quality=self.screencast_quality,
            _capture_every_nth=self.screencast_every_nth_frame,
            last_actor=username or host_username,
        )
        self.sessions[key] = session
        session._frame_task = asyncio.create_task(self._session_frame_loop(session))

        # Inject per-session audio capture & Opus encoding + cursor sync + YouTube ad-block & recovery
        if self.enable_audio_capture:
            await context.add_init_script(_AUDIO_CAPTURE_INIT_SCRIPT)
        await context.add_init_script(_CURSOR_TRACK_INIT_SCRIPT)
        await context.add_init_script(_LINK_TARGET_INIT_SCRIPT)
        await context.add_init_script(_YOUTUBE_ADBLOCK_INIT_SCRIPT)
        await context.add_init_script(_YOUTUBE_RECOVERY_INIT_SCRIPT)

        async def on_report_ad_blocked(source) -> None:
            if session._closing:
                return
            if session.ad_blocking_enabled and session.compatibility_mode != "relaxed":
                session.ads_blocked += 1
                self._schedule_stats_emit(session)

        await context.expose_binding("__ssReportAdBlocked", on_report_ad_blocked)

        async def on_cursor_change(source, cursor_name: str) -> None:
            if session._closing or not cursor_name:
                return
            src_page = source.get("page") if isinstance(source, dict) else None
            active_tab = session.tabs.get(session.active_tab_id) if session.active_tab_id else None
            if not active_tab or (src_page is not None and active_tab.page != src_page):
                return
            clean_cursor = str(cursor_name).strip().lower() or "default"
            if active_tab.cursor == clean_cursor:
                return
            active_tab.cursor = clean_cursor
            await self._emit({
                "type": "CURSOR",
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "tabId": active_tab.tab_id,
                "cursor": clean_cursor,
            })

        await context.expose_binding("__ssReportCursor", on_cursor_change)

        async def on_audio_chunk(source, _js_seq: int, rel_ms: int, b64_data: str) -> None:
            if session._closing or not b64_data or not self._audio_callback:
                return
            src_page = source.get("page") if isinstance(source, dict) else None
            active_tab = session.tabs.get(session.active_tab_id) if session.active_tab_id else None
            if not active_tab or (src_page is not None and active_tab.page != src_page):
                return
            try:
                opus_bytes = base64.b64decode(b64_data)
            except Exception:
                return
            if not opus_bytes:
                return

            # Suppress redundant Opus DTX silence packets after 2 consecutive silence frames
            if len(opus_bytes) <= 4:
                session._audio_silent_streak += 1
                if session._audio_silent_streak > 2:
                    return
            else:
                session._audio_silent_streak = 0

            now_mono_ms = time.monotonic() * 1000.0
            # Align audio presentation stamp with 20ms Opus frame capture start + smooth PLL drift tracking
            target_base_ms = (now_mono_ms - 20.0) - float(rel_ms)
            if (
                session._audio_base_mono_ms is None
                or rel_ms < session._audio_last_rel_ms
                or (rel_ms - session._audio_last_rel_ms) > 500
                or abs(session._audio_base_mono_ms - target_base_ms) > 90.0
            ):
                session._audio_base_mono_ms = target_base_ms
            else:
                session._audio_base_mono_ms += 0.08 * (target_base_ms - session._audio_base_mono_ms)
            session._audio_last_rel_ms = int(rel_ms)
            ts_ms = round(session._audio_base_mono_ms + float(rel_ms), 2)
            if ts_ms <= session._audio_last_ts_ms:
                ts_ms = round(session._audio_last_ts_ms + 0.01, 2)
            session._audio_last_ts_ms = ts_ms

            session._audio_seq += 1
            session._audio_packets_emitted += 1
            await self._emit_audio(
                {
                    "sessionKey": session.session_key,
                    "roomCode": session.room_code,
                    "isPrivate": session.is_private,
                    "ownerUsername": session.owner_username,
                    "tabId": active_tab.tab_id,
                    "seq": session._audio_seq,
                    "tsMs": ts_ms,
                    "reset": False,
                },
                opus_bytes,
            )

        await context.expose_binding("__ssPushAudioChunk", on_audio_chunk)

        # Route interception for SSRF + Ad/Tracker filtering on all pages/redirects/subresources
        async def handle_route(route: Route):
            req = route.request
            req_url = req.url
            res_type = req.resource_type

            # Allow internal browser schemes (blob: and data:) immediately
            if req_url.startswith(("blob:", "data:")):
                await route.continue_()
                return

            page_url = ""
            try:
                if req.frame and req.frame.page:
                    page_url = req.frame.page.url
            except Exception:
                pass

            if not page_url:
                try:
                    headers = req.headers or {}
                    page_url = headers.get("referer") or headers.get("origin") or ""
                except Exception:
                    pass

            # 1. Fast synchronous scheme / host / literal IP SSRF check before any filtering or DNS
            allowed_fast, _, reason_fast = validate_navigation_url(
                req_url,
                allow_about_blank=True,
                resolve_dns=False,
                extra_blocked_hosts=self.extra_blocked_hosts,
            )
            if not allowed_fast:
                if req.is_navigation_request() and req.frame == (req.frame.page.main_frame if req.frame else None):
                    await self._mark_page_error(session, req.frame.page, reason_fast)
                await route.abort("blockedbyclient")
                return

            # 2. Ad & Tracker filtering BEFORE DNS lookup to avoid wasted external DNS queries
            decision, _ = self.filter_engine.evaluate(
                request_url=req_url,
                resource_type=res_type,
                page_url=page_url,
                ad_blocking_enabled=session.ad_blocking_enabled,
                tracker_protection_enabled=session.tracker_protection_enabled,
                compatibility_mode=session.compatibility_mode,
            )
            if decision == "block_ad":
                session.ads_blocked += 1
                self._schedule_stats_emit(session)
                await route.abort("blockedbyclient")
                return
            if decision == "block_tracker":
                session.trackers_blocked += 1
                self._schedule_stats_emit(session)
                await route.abort("blockedbyclient")
                return

            # 3. Non-blocking DNS-backed SSRF check (cached inside ssrf_guard + executed off event loop)
            # Skip heavy repeated external DNS queries on known allowlisted CDN/media hosts to prevent
            # streaming chunk under-runs and playback errors.
            parsed_req = urlparse(req_url)
            req_hostname = (parsed_req.hostname or "").lower().rstrip(".")
            is_allowlisted = bool(self.filter_engine._matches_domain(req_hostname, self.filter_engine.allow_domains))

            if not is_allowlisted:
                allowed, _, reason = await asyncio.to_thread(
                    validate_navigation_url,
                    req_url,
                    True,
                    True,
                    self.extra_blocked_hosts,
                )
                if not allowed:
                    if req.is_navigation_request() and req.frame == (req.frame.page.main_frame if req.frame else None):
                        await self._mark_page_error(session, req.frame.page, reason)
                    await route.abort("blockedbyclient")
                    return

            await route.continue_()

        await context.route("**/*", handle_route)

        # Pop-up / intrusive window.open blocking at context level
        def on_new_context_page(page: Page):
            if not session._allowing_explicit_tab and session.popup_blocking_enabled:
                session.popups_blocked += 1
                asyncio.create_task(self._close_blocked_popup(session, page))

        context.on("page", on_new_context_page)

        # Create initial tab opening Google as the default New Tab page
        await self._create_tab_internal(
            session,
            initial_url=self.default_new_tab_url,
            actor=session.owner_username,
        )
        return session

    async def _close_blocked_popup(self, session: BrowserSessionState, page: Page) -> None:
        try:
            await page.close()
        except Exception:
            pass
        await self._emit_stats_update(session)

    async def _mark_page_error(self, session: BrowserSessionState, page: Page, error_msg: str) -> None:
        for tab in session.tabs.values():
            if tab.page == page:
                tab.error = error_msg
                tab.loading = False
                await self._emit_tab_update(session)
                break

    def _schedule_stats_emit(self, session: BrowserSessionState) -> None:
        if session._closing or session._stats_emit_task is not None:
            return

        async def _debounced():
            try:
                elapsed = time.monotonic() - session._stats_emit_last_at
                wait_s = max(0.35, 0.55 - elapsed) if session._stats_emit_last_at > 0 else 0.35
                await asyncio.sleep(wait_s)
                if not session._closing and session.session_key in self.sessions:
                    await self._emit_stats_update(session)
            except asyncio.CancelledError:
                pass
            finally:
                session._stats_emit_task = None

        session._stats_emit_task = asyncio.create_task(_debounced())

    async def _apply_cosmetic_css(self, session: BrowserSessionState, tab: TabState) -> None:
        if session._closing:
            return
        try:
            url = tab.page.url or tab.url or ""
            if not url or url == "about:blank":
                return
            should_hide = session.ad_blocking_enabled and session.compatibility_mode != "relaxed"
            hostname = (urlparse(url).hostname or "").lower()
            css_text = self.filter_engine.get_cosmetic_css(hostname) if should_hide else ""
            await tab.page.evaluate(
                """([css, enabled]) => {
                    window.__ssSetAdBlockEnabled?.(enabled);
                    const id = 'syncstream-cosmetic-filter';
                    let el = document.getElementById(id);
                    if (!css) {
                        if (el) el.remove();
                        return;
                    }
                    if (!el) {
                        el = document.createElement('style');
                        el.id = id;
                        (document.head || document.documentElement).appendChild(el);
                    }
                    if (el.textContent !== css) {
                        el.textContent = css;
                    }
                }""",
                [css_text, should_hide],
            )
        except Exception:
            pass

    async def close_session(self, session_key: str) -> None:
        session = self.sessions.pop(session_key, None)
        if not session:
            return
        session._closing = True
        if session._stats_emit_task:
            session._stats_emit_task.cancel()
            try:
                await session._stats_emit_task
            except asyncio.CancelledError:
                pass
            session._stats_emit_task = None
        if session._frame_task:
            session._frame_task.cancel()
            try:
                await session._frame_task
            except asyncio.CancelledError:
                pass
            session._frame_task = None
        if session._emit_in_flight_task:
            session._emit_in_flight_task.cancel()
            try:
                await session._emit_in_flight_task
            except asyncio.CancelledError:
                pass
            session._emit_in_flight_task = None
        for tab in list(session.tabs.values()):
            tab._closed = True
            self._cancel_tab_nav(tab)
            await self._stop_screencast(session, tab)
            try:
                await tab.page.evaluate("() => { window.__ssStopAudio?.(); }")
            except Exception:
                pass
            try:
                await tab.page.close()
            except Exception:
                pass
        session._audio_seq += 1
        await self._emit_audio(
            {
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "tabId": "",
                "seq": session._audio_seq,
                "tsMs": round(time.monotonic() * 1000.0, 2),
                "reset": True,
            },
            b"",
        )
        session.tabs.clear()
        session.tab_order.clear()
        try:
            await session.context.close()
        except Exception:
            pass
        if not self.sessions and not self.prewarm_browser:
            await self._shutdown_browser_if_idle()

    async def close_room_sessions(self, room_code: str) -> None:
        keys = [k for k, s in self.sessions.items() if s.room_code == room_code]
        for k in keys:
            await self.close_session(k)

    async def _create_tab_internal(
        self,
        session: BrowserSessionState,
        initial_url: str = "about:blank",
        actor: str = "",
    ) -> TabState:
        if len(session.tab_order) >= self.max_tabs_per_room:
            raise ValueError(f"Maximum tabs per room ({self.max_tabs_per_room}) reached.")

        session._allowing_explicit_tab = True
        try:
            page = await session.context.new_page()
        finally:
            session._allowing_explicit_tab = False

        page.set_default_timeout(15000)
        page.set_default_navigation_timeout(20000)

        tab_id = f"tab-{uuid.uuid4().hex[:8]}"
        tab = TabState(tab_id=tab_id, page=page)
        session.tabs[tab_id] = tab
        session.tab_order.append(tab_id)

        # Page lifecycle hooks
        def on_popup(popup_page: Page):
            if session.popup_blocking_enabled:
                session.popups_blocked += 1
                asyncio.create_task(self._close_blocked_popup(session, popup_page))

        page.on("popup", on_popup)

        def on_close(_):
            asyncio.create_task(self._handle_unexpected_tab_close(session, tab_id))

        page.on("close", on_close)

        def on_framenavigated(frame):
            if frame == page.main_frame:
                asyncio.create_task(self._on_main_navigation(session, tab, frame.url))

        page.on("framenavigated", on_framenavigated)

        def on_load(_):
            asyncio.create_task(self._on_page_loaded(session, tab))

        page.on("load", on_load)

        # Downloads intercepted per-page (permission checked via registered callback or state)
        def on_download(download: Download):
            asyncio.create_task(self._handle_download(session, tab, download))

        page.on("download", on_download)

        await self._switch_active_tab(session, tab_id)

        if initial_url and initial_url != "about:blank":
            await self.navigate_tab(session, tab_id, initial_url, actor=actor)
        else:
            await self._emit_state(session)

        return tab

    async def _handle_unexpected_tab_close(self, session: BrowserSessionState, tab_id: str) -> None:
        if session._closing or tab_id not in session.tabs:
            return
        tab = session.tabs.pop(tab_id)
        tab._closed = True
        self._cancel_tab_nav(tab)
        if tab_id in session.tab_order:
            session.tab_order.remove(tab_id)
        await self._stop_screencast(session, tab)

        if session._closing:
            return
        if session.active_tab_id == tab_id:
            session.active_tab_id = None
            if session.tab_order:
                try:
                    await self._switch_active_tab(session, session.tab_order[-1])
                except Exception:
                    pass
            else:
                try:
                    await self._create_tab_internal(session, self.default_new_tab_url, actor=session.owner_username)
                except Exception:
                    pass
        else:
            await self._emit_tab_update(session)

    async def _on_main_navigation(self, session: BrowserSessionState, tab: TabState, new_url: str) -> None:
        if session._closing or tab._closed:
            return
        tab.url = new_url or "about:blank"
        if tab.url and not tab.url.startswith("chrome-error://"):
            tab.error = None
        if not tab._nav_history or tab._nav_history[tab._nav_index] != tab.url:
            tab._nav_history = tab._nav_history[: tab._nav_index + 1]
            tab._nav_history.append(tab.url)
            tab._nav_index = len(tab._nav_history) - 1
        tab.can_go_back = tab._nav_index > 0
        tab.can_go_forward = tab._nav_index < len(tab._nav_history) - 1
        try:
            title = await tab.page.title()
            tab.title = title or tab.url
        except Exception:
            pass
        await self._apply_cosmetic_css(session, tab)
        await self._emit_tab_update(session)

    async def _on_page_loaded(self, session: BrowserSessionState, tab: TabState) -> None:
        if session._closing or tab._closed:
            return
        tab.loading = False
        try:
            title = await tab.page.title()
            tab.title = title or tab.url or "Untitled"
        except Exception:
            pass
        await self._apply_cosmetic_css(session, tab)

        new_history_entry: Optional[dict] = None
        # Record browsing history ONLY for Shared sessions (never mix Private Login history)
        if not session.is_private and tab.url and tab.url != "about:blank":
            sanitized = sanitize_history_url(tab.url)
            if sanitized:
                last = session.history[0] if session.history else None
                if not last or last.get("url") != sanitized or last.get("tabId") != tab.tab_id:
                    new_history_entry = {
                        "id": uuid.uuid4().hex[:10],
                        "title": (tab.title or sanitized)[:160],
                        "url": sanitized,
                        "tabId": tab.tab_id,
                        "navigatedBy": session.last_actor or session.owner_username,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    session.history.insert(0, new_history_entry)
                    session.history = session.history[:200]
        await self._emit_tab_update(session)
        if new_history_entry is not None:
            await self._emit_history_entry(session, new_history_entry)

    async def _handle_download(self, session: BrowserSessionState, tab: TabState, download: Download) -> None:
        actor = session.last_actor or session.owner_username
        suggested = download.suggested_filename or "download"

        # Ask backend control plane whether actor is allowed to download in this room
        permitted = False
        if self._permission_checker:
            try:
                permitted = await self._permission_checker(session.room_code, actor)
            except Exception:
                permitted = False

        if not permitted:
            try:
                await download.cancel()
            except Exception:
                pass
            await self._emit({
                "type": "DOWNLOAD_EVENT",
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "status": "blocked",
                "filename": suggested,
                "actor": actor,
                "reason": "Download blocked: host permission required",
            })
            return

        is_safe, safe_name, reason = validate_download_filename(suggested)
        if not is_safe:
            try:
                await download.cancel()
            except Exception:
                pass
            await self._emit({
                "type": "DOWNLOAD_EVENT",
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "status": "rejected",
                "filename": safe_name,
                "actor": actor,
                "reason": reason,
            })
            return

        temp_path = self.downloads.base_dir / f"tmp_{uuid.uuid4().hex}"
        try:
            await download.save_as(str(temp_path))
            stored, err = self.downloads.register_file(
                temp_path=temp_path,
                room_code=session.room_code,
                owner_username=actor,
                safe_filename=safe_name,
            )
            if err or not stored:
                await self._emit({
                    "type": "DOWNLOAD_EVENT",
                    "sessionKey": session.session_key,
                    "roomCode": session.room_code,
                    "isPrivate": session.is_private,
                    "ownerUsername": session.owner_username,
                    "status": "rejected",
                    "filename": safe_name,
                    "actor": actor,
                    "reason": err or "Download validation failed",
                })
                return

            await self._emit({
                "type": "DOWNLOAD_EVENT",
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "status": "ready",
                "downloadId": stored.download_id,
                "filename": stored.filename,
                "size": stored.size,
                "contentType": stored.content_type,
                "actor": actor,
            })
        except Exception as exc:
            self.downloads._safe_unlink(temp_path)
            await self._emit({
                "type": "DOWNLOAD_EVENT",
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "status": "rejected",
                "filename": safe_name,
                "actor": actor,
                "reason": f"Download failed: {exc}",
            })

    async def _ack_cdp_frame(self, tab: Optional[TabState], cdp_session_id: int) -> None:
        if tab and tab.cdp:
            try:
                await tab.cdp.send("Page.screencastFrameAck", {"sessionId": cdp_session_id})
            except Exception:
                pass

    @staticmethod
    def _consume_bg_task_exc(task: asyncio.Task) -> None:
        if not task.cancelled():
            try:
                task.exception()
            except Exception:
                pass

    def update_adapt_hint(
        self,
        *,
        room_code: str,
        is_private: bool = False,
        owner_username: str = "",
        hint: dict,
    ) -> None:
        key = self.make_session_key(room_code, is_private=is_private, username=owner_username if is_private else "")
        session = self.sessions.get(key)
        if not session or session._closing:
            return
        session._adapt_hint = dict(hint)
        session._adapt_hint["updatedAt"] = time.monotonic()

    def _compute_tier_params(self, session: BrowserSessionState, tier: int) -> tuple[int, int, int, int, str]:
        # Adaptive ladder: (max_w, max_h, quality, every_nth)
        # Tier 0: HD Solo Desktop (1280x720 @ q46, nth=1)
        # Tier 1: Balanced Default & Mobile-Safe (960x540 @ q46, nth=1)
        # Tier 2: Bandwidth/CPU Constrained Mobile (854x480 @ q40, nth=1)
        # Tier 3: Congested / Slow Link Recovery (854x480 @ q35, nth=2)
        tiers = (
            (1280, 720, min(self.screencast_quality, 48), self.screencast_every_nth_frame),
            (960, 540, min(self.screencast_quality, 46), self.screencast_every_nth_frame),
            (854, 480, min(self.screencast_quality, 40), self.screencast_every_nth_frame),
            (854, 480, min(self.screencast_quality, 35), max(2, self.screencast_every_nth_frame)),
        )
        idx = max(0, min(len(tiers) - 1, tier))
        lim_w, lim_h, cap_q, cap_nth = tiers[idx]
        vw = max(320, int(session.viewport_width))
        vh = max(180, int(session.viewport_height))
        scale = min(1.0, lim_w / float(vw), lim_h / float(vh))
        cap_w = max(320, (int(round(vw * scale)) // 2) * 2)
        cap_h = max(180, (int(round(vh * scale)) // 2) * 2)
        return cap_w, cap_h, cap_q, cap_nth, self.screencast_format

    async def _maybe_adjust_screencast(self, session: BrowserSessionState) -> None:
        now = time.monotonic()
        if (now - session._adapt_last_check_at) < 2.0:
            return
        session._adapt_last_check_at = now

        hint = session._adapt_hint or {}
        hint_fresh = bool(hint) and (now - float(hint.get("updatedAt", 0.0))) <= 8.0
        hint_max_w = int(hint.get("maxWidth", 1280)) if hint_fresh else 1280
        hint_decode_ms = float(hint.get("decodeAvgMs", 0.0)) if hint_fresh else 0.0
        hint_client_drops = int(hint.get("droppedRate", 0)) if hint_fresh else 0
        hint_be_drops = int(hint.get("beDroppedDelta", 0)) if hint_fresh else 0

        send_avg_ms = 0.0
        ack_timeouts_total = 0
        if self._uplink_stats_provider:
            try:
                send_avg_ms, ack_timeouts_total = self._uplink_stats_provider()
            except Exception:
                pass
        worker_drop_delta = session._frames_dropped - session._prev_dropped_snapshot
        session._prev_dropped_snapshot = session._frames_dropped
        ack_to_delta = ack_timeouts_total - session._prev_ack_timeout_snapshot
        session._prev_ack_timeout_snapshot = ack_timeouts_total

        cur_tier = session._adapt_tier
        # Enforce viewer device maxWidth ceiling (e.g., mobile viewers cap Tier >= 1 or 2)
        min_tier = 0
        if session.viewport_width <= 960 or hint_max_w <= 960:
            min_tier = 1
        if hint_max_w <= 854:
            min_tier = 2

        overload = (
            session._encode_ms_ema > 72.0
            or send_avg_ms > 85.0
            or worker_drop_delta >= 3
            or ack_to_delta >= 2
            or hint_decode_ms > 22.0
            or hint_client_drops >= 3
            or hint_be_drops >= 3
        )
        severe = (
            send_avg_ms > 95.0
            or worker_drop_delta >= 8
            or ack_to_delta >= 4
            or hint_decode_ms > 38.0
            or hint_client_drops >= 6
            or hint_be_drops >= 6
        )

        target_tier = max(min_tier, cur_tier)
        if severe and cur_tier < 3:
            target_tier = min(3, max(min_tier, cur_tier + 1))
            session._adapt_last_step_down_at = now
        elif overload and cur_tier < 3:
            target_tier = min(3, max(min_tier, cur_tier + 1))
            session._adapt_last_step_down_at = now
        elif (
            not overload
            and cur_tier > min_tier
            and (now - session._adapt_last_step_down_at) >= 6.0
            and session._encode_ms_ema < 24.0
            and send_avg_ms < 28.0
            and hint_decode_ms < 14.0
        ):
            target_tier = max(min_tier, cur_tier - 1)

        desired = self._compute_tier_params(session, target_tier)
        current = (
            session._capture_width,
            session._capture_height,
            session._capture_quality,
            session._capture_every_nth,
            session._capture_format,
        )
        if target_tier != session._adapt_tier or desired != current:
            session._adapt_tier = target_tier
            session._capture_width, session._capture_height, session._capture_quality, session._capture_every_nth, session._capture_format = desired
            tab = session.tabs.get(session.active_tab_id) if session.active_tab_id else None
            if tab and tab.cdp and tab.screencasting and not session._closing:
                try:
                    await tab.cdp.send(
                        "Page.startScreencast",
                        {
                            "format": session._capture_format,
                            "quality": session._capture_quality,
                            "maxWidth": session._capture_width,
                            "maxHeight": session._capture_height,
                            "everyNthFrame": session._capture_every_nth,
                        },
                    )
                except Exception:
                    pass

    async def _session_frame_loop(self, session: BrowserSessionState) -> None:
        try:
            while not session._closing:
                await session._frame_event.wait()
                session._frame_event.clear()

                pending = session._pending_frame
                session._pending_frame = None
                if not pending:
                    continue

                tab_id, cdp_sid, b64_data, cap_ts_ms, cap_fmt, cap_w, cap_h = pending
                tab = session.tabs.get(tab_id)
                if not b64_data or session.active_tab_id != tab_id:
                    await self._ack_cdp_frame(tab, cdp_sid)
                    continue

                try:
                    raw_bytes = base64.b64decode(b64_data, validate=True)
                except Exception:
                    await self._ack_cdp_frame(tab, cdp_sid)
                    continue
                if not raw_bytes:
                    await self._ack_cdp_frame(tab, cdp_sid)
                    continue

                # Skip emitting byte-identical frames when the viewport is idle
                frame_sig = (tab_id, len(raw_bytes), zlib.crc32(raw_bytes))
                if session._last_frame_sig == frame_sig:
                    session._frames_deduped += 1
                    await self._ack_cdp_frame(tab, cdp_sid)
                    continue

                session._last_frame_sig = frame_sig
                session._frames_emitted += 1
                session._frame_bytes_emitted += len(raw_bytes)
                prior_emit = session._emit_in_flight_task
                if prior_emit is not None and not prior_emit.done():
                    try:
                        await prior_emit
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass

                emit_payload = {
                    "type": "FRAME",
                    "sessionKey": session.session_key,
                    "roomCode": session.room_code,
                    "isPrivate": session.is_private,
                    "ownerUsername": session.owner_username,
                    "tabId": tab_id,
                    "format": cap_fmt,
                    "width": cap_w,
                    "height": cap_h,
                    "timestampMs": cap_ts_ms,
                    "data": raw_bytes,
                }
                emit_task = asyncio.create_task(self._emit(emit_payload))
                emit_task.add_done_callback(self._consume_bg_task_exc)
                session._emit_in_flight_task = emit_task
                # Let _emit synchronously enqueue/start WS transmission, then overlap CDP capture with WS RTT
                await asyncio.sleep(0)
                if not session._closing:
                    await self._ack_cdp_frame(tab, cdp_sid)
                await self._maybe_adjust_screencast(session)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    async def _start_screencast(self, session: BrowserSessionState, tab: TabState) -> None:
        if tab.screencasting:
            return
        try:
            if not tab.cdp:
                tab.cdp = await session.context.new_cdp_session(tab.page)

                def on_frame(params):
                    if session._closing:
                        return
                    data = params.get("data")
                    sid = params.get("sessionId")
                    if sid is not None and tab.cdp:
                        now_wall = time.time()
                        now_mono_ms = time.monotonic() * 1000.0
                        meta = params.get("metadata") or {}
                        cdp_ts = meta.get("timestamp")
                        if cdp_ts:
                            cap_age_ms = max(0.0, min(500.0, (now_wall - float(cdp_ts)) * 1000.0))
                            session._encode_ms_ema = (
                                cap_age_ms if session._encode_ms_ema <= 0.0 else (session._encode_ms_ema * 0.85 + cap_age_ms * 0.15)
                            )
                            cap_mono_ms = now_mono_ms - cap_age_ms
                        else:
                            cap_mono_ms = now_mono_ms

                        # Tier-aware min frame spacing: prevents 60Hz rAF floods and enforces Tier 2/3 FPS ceilings
                        min_interval_ms = 55.0 if session._adapt_tier >= 3 else (38.0 if session._adapt_tier == 2 else 28.0)
                        if (
                            session._last_accepted_cap_mono_ms > 0.0
                            and (cap_mono_ms - session._last_accepted_cap_mono_ms) < min_interval_ms
                            and session._pending_frame is None
                        ):
                            asyncio.create_task(self._ack_cdp_frame(tab, sid))
                            return

                        session._last_accepted_cap_mono_ms = cap_mono_ms
                        if cap_mono_ms <= session._last_video_ts_ms:
                            cap_mono_ms = session._last_video_ts_ms + 0.01
                        session._last_video_ts_ms = cap_mono_ms

                        prev = session._pending_frame
                        if prev is not None:
                            prev_tab_id, prev_sid = prev[0], prev[1]
                            session._frames_dropped += 1
                            asyncio.create_task(self._ack_cdp_frame(session.tabs.get(prev_tab_id), prev_sid))
                        session._pending_frame = (
                            tab.tab_id,
                            sid,
                            data or "",
                            round(cap_mono_ms, 2),
                            session._capture_format,
                            session._capture_width,
                            session._capture_height,
                        )
                        session._frame_event.set()

                tab.cdp.on("Page.screencastFrame", on_frame)

            desired = self._compute_tier_params(session, session._adapt_tier)
            session._capture_width, session._capture_height, session._capture_quality, session._capture_every_nth, session._capture_format = desired
            await tab.cdp.send(
                "Page.startScreencast",
                {
                    "format": session._capture_format,
                    "quality": session._capture_quality,
                    "maxWidth": session._capture_width,
                    "maxHeight": session._capture_height,
                    "everyNthFrame": session._capture_every_nth,
                },
            )
            tab.screencasting = True
            session._screencast_active_tab = tab.tab_id
        except Exception:
            tab.screencasting = False

    async def _stop_screencast(self, session: BrowserSessionState, tab: TabState) -> None:
        if tab.cdp and tab.screencasting:
            try:
                await tab.cdp.send("Page.stopScreencast")
            except Exception:
                pass
        tab.screencasting = False

    async def _switch_active_tab(self, session: BrowserSessionState, tab_id: str) -> None:
        if tab_id not in session.tabs:
            raise ValueError("Tab not found")

        if session.active_tab_id and session.active_tab_id in session.tabs and session.active_tab_id != tab_id:
            old_tab = session.tabs[session.active_tab_id]
            await self._stop_screencast(session, old_tab)
            try:
                await old_tab.page.evaluate("() => { window.__ssSetAudioEnabled?.(false); }")
            except Exception:
                pass

        session.active_tab_id = tab_id
        session._last_frame_sig = None
        session._audio_base_mono_ms = None
        session._audio_last_ts_ms = 0.0
        session._audio_silent_streak = 0
        session._audio_seq += 1
        await self._emit_audio(
            {
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "tabId": tab_id,
                "seq": session._audio_seq,
                "tsMs": round(time.monotonic() * 1000.0, 2),
                "reset": True,
            },
            b"",
        )
        new_tab = session.tabs[tab_id]
        new_tab.cursor = "default"
        try:
            await new_tab.page.evaluate("() => { window.__ssSetAudioEnabled?.(true); }")
        except Exception:
            pass
        try:
            await new_tab.page.bring_to_front()
        except Exception:
            pass
        await self._start_screencast(session, new_tab)
        await self.capture_single_frame(session, new_tab)
        await self._emit_tab_update(session)
        await self._emit({
            "type": "CURSOR",
            "sessionKey": session.session_key,
            "roomCode": session.room_code,
            "isPrivate": session.is_private,
            "ownerUsername": session.owner_username,
            "tabId": tab_id,
            "cursor": "default",
        })

    async def capture_single_frame(self, session: BrowserSessionState, tab: Optional[TabState] = None) -> None:
        target = tab or (session.tabs.get(session.active_tab_id) if session.active_tab_id else None)
        if not target or session._closing:
            return
        try:
            img_bytes = await target.page.screenshot(type="jpeg", quality=self.screencast_quality)
            session._last_frame_sig = (
                target.tab_id,
                len(img_bytes),
                zlib.crc32(img_bytes),
            )
            session._frames_emitted += 1
            await self._emit({
                "type": "FRAME",
                "sessionKey": session.session_key,
                "roomCode": session.room_code,
                "isPrivate": session.is_private,
                "ownerUsername": session.owner_username,
                "tabId": target.tab_id,
                "format": "jpeg",
                "width": session.viewport_width,
                "height": session.viewport_height,
                "timestampMs": round(time.monotonic() * 1000.0, 2),
                "data": img_bytes,
            })
        except Exception:
            pass

    def _cancel_tab_nav(self, tab: TabState) -> None:
        tab._nav_seq += 1
        task = tab._nav_task
        tab._nav_task = None
        if task is not None and not task.done():
            task.cancel()

    async def navigate_tab(
        self,
        session: BrowserSessionState,
        tab_id: Optional[str],
        raw_input: str,
        actor: str = "",
    ) -> dict:
        async with session._lock:
            if session._closing:
                return {"ok": False, "error": "Session closed"}
            session.last_activity = time.time()
            if actor:
                session.last_actor = actor
            target_id = tab_id or session.active_tab_id
            if not target_id or target_id not in session.tabs:
                raise ValueError("Active tab not found")
            tab = session.tabs[target_id]
            if tab._closed:
                return {"ok": False, "error": "Tab closed"}

        # Run URL normalization + DNS SSRF validation outside session._lock
        candidate_url = normalize_user_input_to_url(raw_input)
        allowed, clean_url, reason = await asyncio.to_thread(
            validate_navigation_url,
            candidate_url,
            allow_about_blank=False,
            resolve_dns=True,
            extra_blocked_hosts=self.extra_blocked_hosts,
        )

        async with session._lock:
            if session._closing or target_id not in session.tabs or session.tabs[target_id] is not tab or tab._closed:
                return {"ok": False, "error": "Tab closed"}
            self._cancel_tab_nav(tab)
            nav_seq = tab._nav_seq
            if not allowed:
                tab.error = reason
                tab.loading = False
                bad_emit = True
            else:
                tab.loading = True
                tab.error = None
                bad_emit = False

        if bad_emit:
            await self._emit_tab_update(session)
            return {"ok": False, "error": reason}

        await self._emit_tab_update(session)

        _TRANSIENT_NAV_MARKERS = (
            "ERR_NETWORK_CHANGED",
            "ERR_CONNECTION_RESET",
            "ERR_CONNECTION_CLOSED",
            "ERR_TIMED_OUT",
            "ERR_NAME_NOT_RESOLVED",
            "ERR_INTERNET_DISCONNECTED",
        )

        async def _do_goto() -> None:
            try:
                await tab.page.goto(clean_url, wait_until="domcontentloaded", timeout=20000)
            except Exception as first_exc:
                err_str = str(first_exc)
                if not any(m in err_str for m in _TRANSIENT_NAV_MARKERS):
                    raise
                await asyncio.sleep(0.4)
                if session._closing or tab._closed or tab._nav_seq != nav_seq:
                    return
                await tab.page.goto(clean_url, wait_until="domcontentloaded", timeout=20000)

        goto_task = asyncio.create_task(_do_goto())
        tab._nav_task = goto_task
        try:
            await goto_task
            if session._closing or tab._closed or tab._nav_seq != nav_seq:
                return {"ok": False, "error": "Navigation superseded"}
            try:
                page_title = await tab.page.title()
            except Exception:
                page_title = ""
            async with session._lock:
                if session._closing or tab._closed or tab._nav_seq != nav_seq:
                    return {"ok": False, "error": "Navigation superseded"}
                tab.url = tab.page.url or clean_url
                tab.title = page_title or tab.url
                tab.loading = False
                tab.error = None
                need_cap = not tab.screencasting
            if need_cap:
                await self.capture_single_frame(session, tab)
            await self._emit_tab_update(session)
            return {"ok": True, "url": tab.url, "title": tab.title}
        except asyncio.CancelledError:
            async with session._lock:
                if not tab._closed and tab._nav_seq == nav_seq:
                    tab.loading = False
            return {"ok": False, "error": "Navigation superseded"}
        except Exception as exc:
            if session._closing or tab._closed or tab._nav_seq != nav_seq:
                return {"ok": False, "error": "Tab closed"}
            err_msg = f"Failed to load page: {exc}"
            async with session._lock:
                if tab._nav_seq == nav_seq and not tab._closed:
                    tab.loading = False
                    tab.error = err_msg
            await self._emit_tab_update(session)
            return {"ok": False, "error": err_msg}
        finally:
            if tab._nav_task is goto_task:
                tab._nav_task = None

    async def _navigate_history_action(
        self,
        session: BrowserSessionState,
        tab_id: Optional[str],
        action: str,
        actor: str = "",
    ) -> dict:
        async with session._lock:
            if session._closing:
                return {"ok": False, "error": "Session closed"}
            session.last_activity = time.time()
            if actor:
                session.last_actor = actor
            target_id = tab_id or session.active_tab_id
            tab = session.tabs.get(target_id) if target_id else None
            if not tab or tab._closed:
                raise ValueError("No active tab")
            self._cancel_tab_nav(tab)
            nav_seq = tab._nav_seq
            tab.error = None
            if action == "reload":
                tab.loading = True

        if action == "reload":
            await self._emit_tab_update(session)

        async def _do_hist() -> None:
            if action == "back":
                await tab.page.go_back(wait_until="domcontentloaded", timeout=15000)
            elif action == "forward":
                await tab.page.go_forward(wait_until="domcontentloaded", timeout=15000)
            else:
                await tab.page.reload(wait_until="domcontentloaded", timeout=15000)

        nav_task = asyncio.create_task(_do_hist())
        tab._nav_task = nav_task
        err_msg: Optional[str] = None
        try:
            try:
                await nav_task
            except asyncio.CancelledError:
                async with session._lock:
                    if not tab._closed and tab._nav_seq == nav_seq:
                        tab.loading = False
                return {"ok": False, "error": "Navigation superseded"}
            except Exception as exc:
                if action == "reload":
                    err_msg = f"Reload failed: {exc}"

            if session._closing or tab._closed or tab._nav_seq != nav_seq:
                return {"ok": False, "error": "Navigation superseded"}

            try:
                page_title = await tab.page.title()
            except Exception:
                page_title = ""

            async with session._lock:
                if session._closing or tab._closed or tab._nav_seq != nav_seq:
                    return {"ok": False, "error": "Navigation superseded"}
                if action == "back":
                    if tab._nav_index > 0:
                        tab._nav_index -= 1
                    tab.url = tab.page.url
                    tab.title = page_title or tab.url
                    tab.can_go_back = tab._nav_index > 0
                    tab.can_go_forward = tab._nav_index < len(tab._nav_history) - 1
                elif action == "forward":
                    if tab._nav_index < len(tab._nav_history) - 1:
                        tab._nav_index += 1
                    tab.url = tab.page.url
                    tab.title = page_title or tab.url
                    tab.can_go_back = tab._nav_index > 0
                    tab.can_go_forward = tab._nav_index < len(tab._nav_history) - 1
                else:
                    tab.loading = False
                    if err_msg:
                        tab.error = err_msg
                need_cap = not tab.screencasting

            if need_cap:
                await self.capture_single_frame(session, tab)
            await self._emit_tab_update(session)
            return {"ok": True}
        finally:
            if tab._nav_task is nav_task:
                tab._nav_task = None

    async def execute_action(self, session: BrowserSessionState, actor: str, payload: dict) -> dict:
        action = payload.get("action")
        tab_id = payload.get("tabId") or session.active_tab_id

        # Network/history navigation runs outside session._lock so concurrent clicks, moves, typing, and scrolling never block.
        if action == "navigate":
            return await self.navigate_tab(session, tab_id, payload.get("url", ""), actor=actor)
        if action in ("back", "forward", "reload"):
            return await self._navigate_history_action(session, tab_id, str(action), actor=actor)

        if action == "new_tab":
            target_url = payload.get("url") or self.default_new_tab_url
            t_wait = time.perf_counter()
            async with session._lock:
                lock_wait_ms = (time.perf_counter() - t_wait) * 1000.0
                t_run = time.perf_counter()
                session.last_activity = time.time()
                if actor:
                    session.last_actor = actor
                created = await self._create_tab_internal(session, initial_url="about:blank", actor=actor)
                exec_ms = (time.perf_counter() - t_run) * 1000.0
            if exec_ms >= 50.0 or lock_wait_ms >= 20.0:
                logger.info(
                    "[ActionExec] room=%s action=new_tab lockWaitMs=%.2f execMs=%.2f",
                    session.room_code,
                    lock_wait_ms,
                    exec_ms,
                )
            if target_url and target_url != "about:blank":
                await self.navigate_tab(session, created.tab_id, target_url, actor=actor)
            return {"ok": True, "tabId": created.tab_id}

        if action == "close_tab":
            reset_url: Optional[str] = None
            t_wait = time.perf_counter()
            async with session._lock:
                lock_wait_ms = (time.perf_counter() - t_wait) * 1000.0
                t_run = time.perf_counter()
                session.last_activity = time.time()
                if actor:
                    session.last_actor = actor
                if not tab_id or tab_id not in session.tabs:
                    raise ValueError("Tab not found")
                if len(session.tab_order) == 1:
                    self._cancel_tab_nav(session.tabs[tab_id])
                    reset_url = self.default_new_tab_url
                else:
                    t = session.tabs.pop(tab_id)
                    t._closed = True
                    self._cancel_tab_nav(t)
                    session.tab_order.remove(tab_id)
                    await self._stop_screencast(session, t)
                    try:
                        await t.page.close()
                    except Exception:
                        pass
                    if session.active_tab_id == tab_id:
                        await self._switch_active_tab(session, session.tab_order[-1])
                    else:
                        await self._emit_tab_update(session)
                    exec_ms = (time.perf_counter() - t_run) * 1000.0
                    if exec_ms >= 50.0 or lock_wait_ms >= 20.0:
                        logger.info(
                            "[ActionExec] room=%s action=close_tab lockWaitMs=%.2f execMs=%.2f",
                            session.room_code,
                            lock_wait_ms,
                            exec_ms,
                        )
                    return {"ok": True}
            if reset_url is not None:
                await self.navigate_tab(session, tab_id, reset_url, actor=actor)
                return {"ok": True}

        t_wait = time.perf_counter()
        async with session._lock:
            lock_wait_ms = (time.perf_counter() - t_wait) * 1000.0
            t_run = time.perf_counter()
            try:
                return await self._execute_action_locked(session, actor, payload)
            finally:
                exec_ms = (time.perf_counter() - t_run) * 1000.0
                if exec_ms >= 50.0 or lock_wait_ms >= 20.0:
                    logger.info(
                        "[ActionExec] room=%s action=%s lockWaitMs=%.2f execMs=%.2f",
                        session.room_code,
                        payload.get("action"),
                        lock_wait_ms,
                        exec_ms,
                    )

    async def _execute_action_locked(self, session: BrowserSessionState, actor: str, payload: dict) -> dict:
        if True:
            session.last_activity = time.time()
            if actor:
                session.last_actor = actor

            action = payload.get("action")
            tab_id = payload.get("tabId") or session.active_tab_id
            tab = session.tabs.get(tab_id) if tab_id else None

            if action == "switch_tab":
                if not tab_id:
                    raise ValueError("Missing tabId")
                await self._switch_active_tab(session, tab_id)
                return {"ok": True}

            if not tab:
                raise ValueError("No active tab")

            if action == "resize":
                w = max(360, min(1600, int(payload.get("width", self.screencast_max_width))))
                h = max(240, min(1000, int(payload.get("height", self.screencast_max_height))))
                session.viewport_width = w
                session.viewport_height = h
                if w > 960 and int((session._adapt_hint or {}).get("maxWidth", 1280)) > 960 and session._adapt_tier > 0:
                    session._adapt_tier = 0
                elif w <= 960 and session._adapt_tier < 1:
                    session._adapt_tier = 1
                for t in session.tabs.values():
                    try:
                        await t.page.set_viewport_size({"width": w, "height": h})
                    except Exception:
                        pass
                await self._stop_screencast(session, tab)
                await self._start_screencast(session, tab)
                await self.capture_single_frame(session, tab)
                await self._emit_tab_update(session)
                return {"ok": True}

            # Pointer / Keyboard / Scroll input actions
            # CDP screencast automatically streams updated paints; only fallback to single screenshot when not screencasting.
            if action == "click":
                x = float(payload.get("x", 0))
                y = float(payload.get("y", 0))
                button = payload.get("button", "left")
                click_count = int(payload.get("clickCount", 1))
                await tab.page.mouse.click(x, y, button=button, click_count=click_count)
                if not tab.screencasting:
                    await self.capture_single_frame(session, tab)
                return {"ok": True}

            if action == "mouse_down":
                x = float(payload.get("x", 0))
                y = float(payload.get("y", 0))
                button = payload.get("button", "left")
                click_count = max(1, int(payload.get("clickCount", 1)))
                await tab.page.mouse.move(x, y)
                await tab.page.mouse.down(button=button, click_count=click_count)
                return {"ok": True}

            if action == "mouse_up":
                x = float(payload.get("x", 0))
                y = float(payload.get("y", 0))
                button = payload.get("button", "left")
                click_count = max(1, int(payload.get("clickCount", 1)))
                await tab.page.mouse.move(x, y)
                await tab.page.mouse.up(button=button, click_count=click_count)
                if not tab.screencasting:
                    await self.capture_single_frame(session, tab)
                return {"ok": True}

            if action == "mouse_move":
                await tab.page.mouse.move(float(payload.get("x", 0)), float(payload.get("y", 0)))
                return {"ok": True}

            if action == "wheel":
                dx = float(payload.get("deltaX", 0))
                dy = float(payload.get("deltaY", 0))
                await tab.page.mouse.wheel(dx, dy)
                if not tab.screencasting:
                    await self.capture_single_frame(session, tab)
                return {"ok": True}

            if action == "key_press":
                key = str(payload.get("key", ""))
                if key:
                    await tab.page.keyboard.press(key)
                    if not tab.screencasting:
                        await self.capture_single_frame(session, tab)
                return {"ok": True}

            if action == "type_text":
                text = str(payload.get("text", ""))
                if text:
                    if len(text) > 1:
                        await tab.page.keyboard.insert_text(text)
                    else:
                        await tab.page.keyboard.type(text)
                    if not tab.screencasting:
                        await self.capture_single_frame(session, tab)
                return {"ok": True}

            raise ValueError(f"Unsupported action: {action}")

    async def set_policy(self, session: BrowserSessionState, policy: dict) -> dict:
        cosmetic_changed = False
        if "adBlockingEnabled" in policy:
            new_ad = bool(policy["adBlockingEnabled"])
            if session.ad_blocking_enabled != new_ad:
                cosmetic_changed = True
            session.ad_blocking_enabled = new_ad
        if "trackerProtectionEnabled" in policy:
            session.tracker_protection_enabled = bool(policy["trackerProtectionEnabled"])
        if "popupBlockingEnabled" in policy:
            session.popup_blocking_enabled = bool(policy["popupBlockingEnabled"])
        if "compatibilityMode" in policy and policy["compatibilityMode"] in ("standard", "relaxed"):
            if session.compatibility_mode != policy["compatibilityMode"]:
                cosmetic_changed = True
            session.compatibility_mode = policy["compatibilityMode"]
        if "sharedLoginEnabled" in policy and not session.is_private:
            new_val = bool(policy["sharedLoginEnabled"])
            # If host turns Shared Login OFF, wipe cookies/storage in the shared context
            if session.shared_login_enabled and not new_val:
                try:
                    await session.context.clear_cookies()
                    await session.context.clear_permissions()
                except Exception:
                    pass
            session.shared_login_enabled = new_val

        if cosmetic_changed:
            for t in list(session.tabs.values()):
                await self._apply_cosmetic_css(session, t)

        await self._emit_state(session)
        return self.serialize_session(session)

    async def clear_history(self, session: BrowserSessionState) -> dict:
        if not session.is_private:
            session.history.clear()
        await self._emit_history_clear(session)
        return self.serialize_session(session)

    def _serialize_tabs(self, session: BrowserSessionState) -> tuple[list[dict], tuple]:
        tabs_list = []
        tab_sigs = []
        for tid in session.tab_order:
            t = session.tabs.get(tid)
            if not t:
                continue
            clean_url = sanitize_history_url(t.url) if t.url != "about:blank" else "about:blank"
            tabs_list.append({
                "tabId": t.tab_id,
                "title": t.title,
                "url": clean_url,
                "loading": t.loading,
                "canGoBack": t.can_go_back,
                "canGoForward": t.can_go_forward,
                "error": t.error,
            })
            tab_sigs.append((t.tab_id, t.title, clean_url, t.loading, t.can_go_back, t.can_go_forward, t.error))
        sig = (session.active_tab_id, session.viewport_width, session.viewport_height, tuple(tab_sigs))
        return tabs_list, sig

    def serialize_session(self, session: BrowserSessionState) -> dict:
        tabs_list, tab_sig = self._serialize_tabs(session)
        session._last_tab_sig = tab_sig
        session._last_stats_sig = (session.ads_blocked, session.trackers_blocked, session.popups_blocked)

        return {
            "sessionKey": session.session_key,
            "roomCode": session.room_code,
            "isPrivate": session.is_private,
            "ownerUsername": session.owner_username,
            "browserName": self.browser_name,
            "browserVersion": self.browser_version,
            "searchEngine": "Google Search",
            "newTabUrl": self.default_new_tab_url,
            "activeTabId": session.active_tab_id,
            "tabs": tabs_list,
            "maxTabs": self.max_tabs_per_room,
            "adBlockingEnabled": session.ad_blocking_enabled,
            "trackerProtectionEnabled": session.tracker_protection_enabled,
            "popupBlockingEnabled": session.popup_blocking_enabled,
            "compatibilityMode": session.compatibility_mode,
            "sharedLoginEnabled": session.shared_login_enabled,
            "stats": {
                "adsBlocked": session.ads_blocked,
                "trackersBlocked": session.trackers_blocked,
                "popupsBlocked": session.popups_blocked,
            },
            "history": [] if session.is_private else list(session.history),
            "viewport": {
                "width": session.viewport_width,
                "height": session.viewport_height,
            },
        }

    async def _emit_state(self, session: BrowserSessionState) -> None:
        await self._emit({
            "type": "STATE",
            **self.serialize_session(session),
        })

    async def _emit_tab_update(self, session: BrowserSessionState, force: bool = False) -> None:
        tabs_list, sig = self._serialize_tabs(session)
        if not force and session._last_tab_sig == sig:
            return
        session._last_tab_sig = sig
        await self._emit({
            "type": "TAB_UPDATE",
            "sessionKey": session.session_key,
            "roomCode": session.room_code,
            "isPrivate": session.is_private,
            "ownerUsername": session.owner_username,
            "activeTabId": session.active_tab_id,
            "tabs": tabs_list,
            "viewport": {
                "width": session.viewport_width,
                "height": session.viewport_height,
            },
        })

    async def _emit_stats_update(self, session: BrowserSessionState) -> None:
        sig = (session.ads_blocked, session.trackers_blocked, session.popups_blocked)
        if session._last_stats_sig == sig:
            return
        session._last_stats_sig = sig
        session._stats_emit_last_at = time.monotonic()
        await self._emit({
            "type": "STATS_UPDATE",
            "sessionKey": session.session_key,
            "roomCode": session.room_code,
            "isPrivate": session.is_private,
            "ownerUsername": session.owner_username,
            "stats": {
                "adsBlocked": session.ads_blocked,
                "trackersBlocked": session.trackers_blocked,
                "popupsBlocked": session.popups_blocked,
            },
        })

    async def _emit_history_entry(self, session: BrowserSessionState, entry: dict) -> None:
        if session.is_private:
            return
        await self._emit({
            "type": "HISTORY_ENTRY",
            "sessionKey": session.session_key,
            "roomCode": session.room_code,
            "isPrivate": session.is_private,
            "ownerUsername": session.owner_username,
            "entry": entry,
        })

    async def _emit_history_clear(self, session: BrowserSessionState) -> None:
        await self._emit({
            "type": "HISTORY_CLEAR",
            "sessionKey": session.session_key,
            "roomCode": session.room_code,
            "isPrivate": session.is_private,
            "ownerUsername": session.owner_username,
        })

    async def _shutdown_browser_if_idle(self) -> None:
        async with self._launch_lock:
            if self.sessions:
                return
            if self._browser:
                try:
                    await self._browser.close()
                except Exception:
                    pass
                self._browser = None
            if self._pw:
                try:
                    await self._pw.stop()
                except Exception:
                    pass
                self._pw = None

    def get_resource_metrics(self) -> dict:
        proc = psutil.Process()
        mem_mb = round(proc.memory_info().rss / (1024 * 1024), 1)
        chromium_rss_mb = 0.0
        node_rss_mb = 0.0
        for child in proc.children(recursive=True):
            try:
                cname = child.name().lower()
                rss = child.memory_info().rss / (1024 * 1024)
                if "chrom" in cname or "headless" in cname:
                    chromium_rss_mb += rss
                elif "node" in cname:
                    node_rss_mb += rss
            except Exception:
                pass
        return {
            "browserName": self.browser_name,
            "browserVersion": self.browser_version,
            "browserExecutable": self.resolved_executable,
            "searchEngine": "Google Search",
            "newTabUrl": self.default_new_tab_url,
            "workerMemoryMb": mem_mb,
            "nodeDriverMemoryMb": round(node_rss_mb, 1),
            "chromiumChildrenMemoryMb": round(chromium_rss_mb, 1),
            "systemMemoryPercent": psutil.virtual_memory().percent,
            "systemCpuPercent": psutil.cpu_percent(interval=None),
            "activeSharedRooms": sum(1 for s in self.sessions.values() if not s.is_private),
            "activePrivateSessions": sum(1 for s in self.sessions.values() if s.is_private),
            "maxActiveRooms": self.max_active_rooms,
            "maxPrivateSessions": self.max_private_sessions,
            "maxTabsPerRoom": self.max_tabs_per_room,
            "screencastFormat": self.screencast_format,
            "screencastQuality": self.screencast_quality,
            "screencastEveryNthFrame": self.screencast_every_nth_frame,
            "activeAdaptTier": max((s._adapt_tier for s in self.sessions.values()), default=1),
            "captureWidth": max((s._capture_width for s in self.sessions.values()), default=self.screencast_max_width),
            "captureHeight": max((s._capture_height for s in self.sessions.values()), default=self.screencast_max_height),
            "captureEncodeAvgMs": round(max((s._encode_ms_ema for s in self.sessions.values()), default=0.0), 2),
            "framesEmitted": sum(s._frames_emitted for s in self.sessions.values()),
            "framesDropped": sum(s._frames_dropped for s in self.sessions.values()),
            "framesDeduped": sum(s._frames_deduped for s in self.sessions.values()),
            "frameBytesEmitted": sum(s._frame_bytes_emitted for s in self.sessions.values()),
            "audioPacketsEmitted": sum(s._audio_packets_emitted for s in self.sessions.values()),
            "audioPacketsDropped": sum(s._audio_packets_dropped for s in self.sessions.values()),
            "filterStats": self.filter_engine.get_stats(),
        }
