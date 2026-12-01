import asyncio
import json
import logging
import os
import re
import time
from functools import lru_cache
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("syncstream.filter")

DEFAULT_FILTER_SOURCES: list[dict[str, str]] = [
    {
        "name": "peter_lowe_ads_trackers",
        "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext",
        "category": "ad",
        "format": "abp",
    },
    {
        "name": "easylist",
        "url": "https://easylist.to/easylist/easylist.txt",
        "category": "ad",
        "format": "abp",
    },
    {
        "name": "easyprivacy",
        "url": "https://easylist.to/easylist/easyprivacy.txt",
        "category": "tracker",
        "format": "abp",
    },
]

_TRACKER_KEYWORDS = ("analytics", "gtag", "gtm", "fbevents", "track", "pixel", "collect", "beacon", "telemetry")

# YouTube playback/attestation/SABR endpoints that must not be blocked to avoid
# HTML5_SPS_UMP_STATUS_REJECTED / BROWSER_OR_EXTENSION_ERROR ("Something went wrong").
_YOUTUBE_PLAYBACK_COMPAT_PATHS = (
    "/youtubei/v1/player",
    "/youtubei/v1/log_event",
    "/youtubei/v1/att/",
    "/api/stats/atr",
    "/api/stats/playback",
    "/api/stats/watchtime",
    "/api/stats/delayplay",
    "/ptracking",
    "/get_midroll_info",
)

_VALID_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_ABP_DOMAIN_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^?(?:\$(.*))?$")
_HOSTS_LINE_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9.-]+)$")

# High-confidence cosmetic CSS selectors for ad containers (never hides video player or primary content)
_GENERAL_COSMETIC_CSS = """
ins.adsbygoogle,
.adsbygoogle[data-ad-status],
[id^="google_ads_iframe"],
[id^="div-gpt-ad-"],
.taboola-container,
#taboola-below-article-thumbnails,
.OUTBRAIN[data-widget-id] {
  display: none !important;
}
"""

_YOUTUBE_COSMETIC_CSS = """
#masthead-ad,
#player-ads,
#offer-module,
ytd-ad-slot-renderer,
ytd-rich-item-renderer:has(ytd-ad-slot-renderer),
ytd-reel-video-renderer:has(ytd-ad-slot-renderer),
ytd-in-feed-ad-layout-renderer,
ytd-banner-promo-renderer,
ytd-promoted-sparkles-web-renderer,
ytd-promoted-sparkles-text-search-renderer,
ytd-promoted-video-renderer,
ytd-compact-promoted-video-renderer,
ytd-search-pyv-renderer,
ytd-display-ad-renderer,
ytd-companion-slot-renderer,
ytd-action-companion-ad-renderer,
ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"],
ytd-video-masthead-ad-v3-renderer,
ytd-primetime-promo-renderer,
ytd-player-legacy-desktop-watch-ads-renderer,
ytd-statement-banner-renderer,
ytd-mealbar-promo-renderer,
yt-mealbar-promo-renderer,
tp-yt-paper-dialog:has(yt-mealbar-promo-renderer),
ytd-popup-container:has(yt-mealbar-promo-renderer),
.ytp-ad-module,
.ytp-ad-player-overlay,
.ytp-ad-player-overlay-layout,
.ytp-ad-player-overlay-instream-info,
.ytp-ad-action-interstitial,
.ytp-ad-overlay-slot,
.ytp-ad-overlay-container,
.ytp-ad-image-overlay,
.ytp-ad-persistent-progress-bar-container,
.ytp-ad-simple-ad-badge,
.ytp-ad-visit-advertiser-link,
.ytp-ad-button-vm,
.ytp-suggested-action-badge,
.ytd-mealbar-promo-renderer,
yt-ad-player-overlay-view-model,
ad-avatar-lockup-card-view-model,
ad-slot-renderer,
ytd-ad-inline-playback-meta-block {
  display: none !important;
}
"""


def parse_filter_lines(lines: Iterable[str], default_category: str = "ad") -> dict[str, set[str] | list[str]]:
    """
    Parse EasyList/EasyPrivacy (ABP), hosts-file, or plain domain lines into compact,
    fast-matching rule sets without cosmetic/scriptlet overhead.
    """
    domains: set[str] = set()
    third_party_domains: set[str] = set()
    exceptions: set[str] = set()
    patterns: list[str] = []

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        # Skip cosmetic/element hiding and scriptlet rules
        if "##" in line or "#@#" in line or "#?#" in line or "#$#" in line:
            continue

        lowered = line.lower()

        # Exception rule: @@||domain.com^
        if lowered.startswith("@@||"):
            rest = lowered[4:].split("$", 1)[0].rstrip("^/")
            if _VALID_HOSTNAME_RE.match(rest):
                exceptions.add(rest)
            continue

        # Hosts format: 0.0.0.0 domain.com
        m_host = _HOSTS_LINE_RE.match(lowered)
        if m_host:
            host = m_host.group(1).rstrip(".")
            if host not in ("localhost", "localhost.localdomain", "local") and _VALID_HOSTNAME_RE.match(host):
                domains.add(host)
            continue

        # ABP domain anchor: ||domain.com^ or ||domain.com^$third-party
        m_abp = _ABP_DOMAIN_RE.match(lowered)
        if m_abp:
            host = m_abp.group(1).rstrip(".")
            opts_raw = m_abp.group(2) or ""
            if not _VALID_HOSTNAME_RE.match(host):
                continue
            opts = {o.strip() for o in opts_raw.split(",") if o.strip()}
            # Skip negated/complex rules we shouldn't treat as blanket domain blocks
            if any(o.startswith(("domain=", "~third-party", "csp=", "redirect", "popup")) for o in opts):
                continue
            if "third-party" in opts:
                third_party_domains.add(host)
            else:
                domains.add(host)
            continue

        # Plain domain line
        if _VALID_HOSTNAME_RE.match(lowered):
            domains.add(lowered)
            continue

        # Safe URL substring path rule (no regexes, no overly short/ambiguous tokens)
        if not lowered.startswith(("/", "http")) and "*" not in lowered:
            continue
        clean_pat = lowered.split("$", 1)[0].strip("|^*")
        if len(clean_pat) >= 8 and not any(ch in clean_pat for ch in ("*", "^", "(", "[", "\\")):
            if clean_pat.startswith(("/", "http://", "https://")) or "." in clean_pat:
                patterns.append(clean_pat)

    return {
        "domains": domains,
        "third_party_domains": third_party_domains,
        "exceptions": exceptions,
        "patterns": patterns,
    }


class FilterEngine:
    """
    EasyList/EasyPrivacy-compatible request and cosmetic filtering engine.
    Combines curated local rules with cached, periodically refreshed reputable lists.
    Best-effort ad and tracker blocking without breaking legitimate websites.
    """

    def __init__(
        self,
        filters_dir: str | None = None,
        cache_ttl_seconds: int | None = None,
        auto_update: bool | None = None,
        sources: list[dict[str, str]] | None = None,
    ):
        base_dir = Path(filters_dir) if filters_dir else Path(__file__).parent / "filters"
        self.filters_dir = base_dir
        self.cache_dir = self.filters_dir / "cache"
        self.compiled_cache_path = self.cache_dir / "compiled_rules.json"
        self.cache_ttl_seconds = (
            cache_ttl_seconds
            if cache_ttl_seconds is not None
            else int(os.getenv("FILTER_CACHE_TTL_SECONDS", "86400"))
        )
        self.auto_update = (
            auto_update
            if auto_update is not None
            else os.getenv("FILTER_AUTO_UPDATE", "false").lower() in ("1", "true", "yes")
        )
        self.sources = sources if sources is not None else DEFAULT_FILTER_SOURCES

        self.ad_domains: set[str] = set()
        self.ad_third_party_domains: set[str] = set()
        self.tracker_domains: set[str] = set()
        self.tracker_third_party_domains: set[str] = set()
        self.allow_domains: set[str] = set()
        self.ad_patterns: list[str] = []
        self.tracker_patterns: list[str] = []
        self.url_patterns: list[str] = []  # backward-compatible combined view

        self._ad_pattern_re: re.Pattern[str] | None = None
        self._tracker_pattern_re: re.Pattern[str] | None = None
        self._last_cache_updated_at: float = 0.0
        self._refresh_lock = asyncio.Lock()

        # Small bounded LRU-wrapped evaluator for fast repeated subresource lookups
        self._eval_cached = lru_cache(maxsize=4096)(self._evaluate_uncached)
        self.reload()

    def _load_lines(self, filename: str) -> list[str]:
        path = self.filters_dir / filename
        if not path.exists():
            return []
        lines: list[str] = []
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip().lower()
                if not line or line.startswith("#") or line.startswith("!"):
                    continue
                lines.append(line)
        return lines

    def _compile_regexes(self) -> None:
        ad_pats = [re.escape(p) for p in self.ad_patterns if p]
        tr_pats = [re.escape(p) for p in self.tracker_patterns if p]
        self._ad_pattern_re = re.compile("|".join(ad_pats)) if ad_pats else None
        self._tracker_pattern_re = re.compile("|".join(tr_pats)) if tr_pats else None

    def _load_compiled_cache(self) -> dict | None:
        if not self.compiled_cache_path.exists():
            return None
        try:
            with open(self.compiled_cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "ad_domains" in data:
                return data
        except Exception:
            return None
        return None

    def reload(self) -> None:
        base_ad_domains = set(self._load_lines("ads_domains.txt"))
        base_tracker_domains = set(self._load_lines("tracker_domains.txt"))
        base_allow_domains = set(self._load_lines("allow_domains.txt"))
        allow_domains = set(base_allow_domains)

        ad_domains = set(base_ad_domains)
        ad_third_party: set[str] = set()
        tracker_domains = set(base_tracker_domains)
        tracker_third_party: set[str] = set()

        ad_patterns: list[str] = []
        tracker_patterns: list[str] = []
        for raw in self._load_lines("url_patterns.txt"):
            if raw.startswith("ad:"):
                ad_patterns.append(raw[3:])
            elif raw.startswith("tracker:"):
                tracker_patterns.append(raw[8:])
            elif any(k in raw for k in _TRACKER_KEYWORDS):
                tracker_patterns.append(raw)
            else:
                ad_patterns.append(raw)

        cached = self._load_compiled_cache()
        if cached:
            self._last_cache_updated_at = float(cached.get("updated_at", 0.0))
            remote_exceptions = set(cached.get("allow_domains", ()))
            cached_tracker_domains = set(cached.get("tracker_domains", ())) - remote_exceptions
            cached_tracker_tp = set(cached.get("tracker_third_party_domains", ())) - remote_exceptions
            cached_ad_domains = set(cached.get("ad_domains", ())) - remote_exceptions
            cached_ad_tp = set(cached.get("ad_third_party_domains", ())) - remote_exceptions

            tracker_domains.update(cached_tracker_domains - base_ad_domains)
            tracker_third_party.update(cached_tracker_tp - base_ad_domains)
            ad_domains.update(cached_ad_domains - base_tracker_domains - cached_tracker_domains)
            ad_third_party.update(cached_ad_tp - base_tracker_domains - cached_tracker_domains - cached_tracker_tp)
            for p in cached.get("ad_patterns", ()):
                if p not in ad_patterns:
                    ad_patterns.append(p)
            for p in cached.get("tracker_patterns", ()):
                if p not in tracker_patterns:
                    tracker_patterns.append(p)

        # Keep curated base lists authoritative and disjoint
        ad_domains -= base_tracker_domains
        ad_third_party -= base_tracker_domains
        tracker_domains -= base_ad_domains
        tracker_third_party -= base_ad_domains

        # Ensure allowlisted infrastructure domains are never shadowed by remote blocklists
        ad_domains -= allow_domains
        ad_third_party -= allow_domains
        tracker_domains -= allow_domains
        tracker_third_party -= allow_domains

        self.ad_domains = ad_domains
        self.ad_third_party_domains = ad_third_party
        self.tracker_domains = tracker_domains
        self.tracker_third_party_domains = tracker_third_party
        self.allow_domains = allow_domains
        self.ad_patterns = ad_patterns
        self.tracker_patterns = tracker_patterns
        self.url_patterns = ad_patterns + tracker_patterns
        self._compile_regexes()
        self._eval_cached.cache_clear()

    def is_cache_stale(self) -> bool:
        if not self.compiled_cache_path.exists():
            return True
        if self._last_cache_updated_at <= 0:
            return True
        return (time.time() - self._last_cache_updated_at) >= self.cache_ttl_seconds

    async def refresh_if_stale(self, force: bool = False) -> bool:
        """
        Download and compile reputable filter lists into compiled_rules.json at most once per TTL.
        Safe no-op if network is unavailable or auto_update is disabled (unless force=True).
        """
        if not force and (not self.auto_update or not self.is_cache_stale()):
            return False

        async with self._refresh_lock:
            if not force and not self.is_cache_stale():
                return False

            compiled: dict[str, set[str] | list[str]] = {
                "ad_domains": set(),
                "ad_third_party_domains": set(),
                "tracker_domains": set(),
                "tracker_third_party_domains": set(),
                "allow_domains": set(),
                "ad_patterns": [],
                "tracker_patterns": [],
            }
            fetched_any = False

            try:
                async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
                    for src in self.sources:
                        url = src.get("url", "")
                        if not url.startswith("https://"):
                            continue
                        try:
                            resp = await client.get(url)
                            if resp.status_code != 200 or len(resp.content) > 10 * 1024 * 1024:
                                continue
                            parsed = parse_filter_lines(resp.text.splitlines(), default_category=src.get("category", "ad"))
                            cat = src.get("category", "ad")
                            if cat == "tracker":
                                compiled["tracker_domains"].update(parsed["domains"])  # type: ignore[arg-type]
                                compiled["tracker_third_party_domains"].update(parsed["third_party_domains"])  # type: ignore[arg-type]
                                for p in parsed["patterns"]:  # type: ignore[union-attr]
                                    if len(compiled["tracker_patterns"]) < 400 and p not in compiled["tracker_patterns"]:
                                        compiled["tracker_patterns"].append(p)
                            else:
                                compiled["ad_domains"].update(parsed["domains"])  # type: ignore[arg-type]
                                compiled["ad_third_party_domains"].update(parsed["third_party_domains"])  # type: ignore[arg-type]
                                for p in parsed["patterns"]:  # type: ignore[union-attr]
                                    if len(compiled["ad_patterns"]) < 400 and p not in compiled["ad_patterns"]:
                                        compiled["ad_patterns"].append(p)
                            compiled["allow_domains"].update(parsed["exceptions"])  # type: ignore[arg-type]
                            fetched_any = True
                        except Exception as exc:
                            logger.debug("Filter source fetch skipped (%s): %s", src.get("name"), exc)
            except Exception as exc:
                logger.debug("Filter refresh client error: %s", exc)
                return False

            if not fetched_any:
                return False

            self.cache_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "updated_at": time.time(),
                "ad_domains": sorted(compiled["ad_domains"]),
                "ad_third_party_domains": sorted(compiled["ad_third_party_domains"]),
                "tracker_domains": sorted(compiled["tracker_domains"]),
                "tracker_third_party_domains": sorted(compiled["tracker_third_party_domains"]),
                "allow_domains": sorted(compiled["allow_domains"]),
                "ad_patterns": compiled["ad_patterns"],
                "tracker_patterns": compiled["tracker_patterns"],
            }
            tmp_path = self.compiled_cache_path.with_suffix(".tmp")
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f)
            tmp_path.replace(self.compiled_cache_path)
            self.reload()
            return True

    @staticmethod
    def _matches_domain(hostname: str, domain_set: set[str]) -> str | None:
        if not domain_set or not hostname:
            return None
        parts = hostname.split(".")
        for i in range(len(parts)):
            candidate = ".".join(parts[i:])
            if candidate in domain_set:
                return candidate
        return None

    @staticmethod
    def _registrable_domain(hostname: str) -> str:
        parts = hostname.split(".")
        if len(parts) <= 2:
            return hostname
        return ".".join(parts[-2:])

    def _evaluate_uncached(
        self,
        request_url: str,
        resource_type: str,
        page_host: str,
        ad_blocking_enabled: bool,
        tracker_protection_enabled: bool,
        compatibility_mode: str,
    ) -> tuple[str, str | None]:
        parsed = urlparse(request_url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            return "allow", None

        # Explicit infrastructure/CDN/auth/media allowlist
        if self._matches_domain(hostname, self.allow_domains):
            return "allow", None

        # Targeted YouTube playback compatibility exceptions (preserve video/SABR/BotGuard
        # handshake without disabling ad/tracker filtering on YouTube banners or other sites)
        is_youtube = (
            page_host == "youtube.com"
            or page_host.endswith(".youtube.com")
            or page_host == "youtu.be"
            or hostname == "youtube.com"
            or hostname.endswith(".youtube.com")
            or hostname == "youtu.be"
            or hostname == "googlevideo.com"
            or hostname.endswith(".googlevideo.com")
        )
        if is_youtube:
            if hostname == "youtube.com" or hostname.endswith(".youtube.com") or hostname == "youtu.be":
                path_lower = (parsed.path or "").lower()
                if any(path_lower.startswith(p) for p in _YOUTUBE_PLAYBACK_COMPAT_PATHS):
                    return "allow", None
            if hostname == "static.doubleclick.net" and (parsed.path or "").lower() == "/instream/ad_status.js":
                return "allow", None
            if hostname == "tpc.googlesyndication.com" and (parsed.path or "").lower().startswith("/sodar/"):
                return "allow", None
            if hostname == "pagead2.googlesyndication.com":
                path_lower = (parsed.path or "").lower()
                # Allow Google BotGuard (/bg/) and SODAR attestation scripts required by YouTube UMP/SABR
                if path_lower.startswith(("/bg/", "/sodar/")) or "id=sodar" in (parsed.query or "").lower():
                    return "allow", None
            if hostname == "adtrafficquality.google" or hostname.endswith(".adtrafficquality.google"):
                return "allow", None
            if hostname in ("jnn-pa.googleapis.com", "csi.gstatic.com", "fcmatch.youtube.com"):
                return "allow", None
            if hostname == "play.google.com" and (parsed.path or "").lower().startswith("/log"):
                return "allow", None

        # Anti-bot and integrity attestation endpoints across all Google services
        if hostname == "pagead2.googlesyndication.com" and (parsed.path or "").lower().startswith(("/bg/", "/sodar/")):
            return "allow", None
        if hostname == "tpc.googlesyndication.com" and (parsed.path or "").lower().startswith("/sodar/"):
            return "allow", None
        if hostname == "adtrafficquality.google" or hostname.endswith(".adtrafficquality.google"):
            return "allow", None

        is_first_party = bool(
            page_host
            and (
                hostname == page_host
                or hostname.endswith(f".{page_host}")
                or self._registrable_domain(hostname) == self._registrable_domain(page_host)
            )
        )

        if compatibility_mode == "relaxed" and is_first_party:
            return "allow", None

        if compatibility_mode == "relaxed" and resource_type in ("document", "stylesheet", "font"):
            return "allow", None

        # Never block primary document navigations unless explicitly an ad-redirect host
        if resource_type != "document":
            if ad_blocking_enabled:
                matched_ad = self._matches_domain(hostname, self.ad_domains)
                if matched_ad:
                    return "block_ad", matched_ad
                if not is_first_party:
                    matched_tp_ad = self._matches_domain(hostname, self.ad_third_party_domains)
                    if matched_tp_ad:
                        return "block_ad", matched_tp_ad

            if tracker_protection_enabled:
                matched_tracker = self._matches_domain(hostname, self.tracker_domains)
                if matched_tracker:
                    return "block_tracker", matched_tracker
                if not is_first_party:
                    matched_tp_tr = self._matches_domain(hostname, self.tracker_third_party_domains)
                    if matched_tp_tr:
                        return "block_tracker", matched_tp_tr

            lowered = request_url.lower()
            if ad_blocking_enabled and self._ad_pattern_re:
                m_ad = self._ad_pattern_re.search(lowered)
                if m_ad:
                    return "block_ad", m_ad.group(0)

            if tracker_protection_enabled and self._tracker_pattern_re:
                m_tr = self._tracker_pattern_re.search(lowered)
                if m_tr:
                    return "block_tracker", m_tr.group(0)

        return "allow", None

    def evaluate(
        self,
        request_url: str,
        resource_type: str = "",
        page_url: str = "",
        ad_blocking_enabled: bool = True,
        tracker_protection_enabled: bool = True,
        compatibility_mode: str = "standard",
    ) -> tuple[str, str | None]:
        """
        Evaluate a subresource or navigation request.
        Returns (decision, matched_rule) where decision is:
          - 'allow'
          - 'block_ad'
          - 'block_tracker'
        """
        if not ad_blocking_enabled and not tracker_protection_enabled:
            return "allow", None

        page_host = (urlparse(page_url).hostname or "").lower().rstrip(".") if page_url else ""
        return self._eval_cached(
            request_url[:512],
            resource_type,
            page_host,
            bool(ad_blocking_enabled),
            bool(tracker_protection_enabled),
            compatibility_mode,
        )

    @staticmethod
    def get_cosmetic_css(hostname: str) -> str:
        host = (hostname or "").lower().rstrip(".")
        if host == "youtube.com" or host.endswith(".youtube.com"):
            return _GENERAL_COSMETIC_CSS + "\n" + _YOUTUBE_COSMETIC_CSS
        return _GENERAL_COSMETIC_CSS

    def get_stats(self) -> dict[str, int | float | bool]:
        return {
            "adDomains": len(self.ad_domains) + len(self.ad_third_party_domains),
            "trackerDomains": len(self.tracker_domains) + len(self.tracker_third_party_domains),
            "allowDomains": len(self.allow_domains),
            "adPatterns": len(self.ad_patterns),
            "trackerPatterns": len(self.tracker_patterns),
            "cachePresent": self.compiled_cache_path.exists(),
            "cacheStale": self.is_cache_stale(),
            "cacheUpdatedAt": self._last_cache_updated_at,
        }
