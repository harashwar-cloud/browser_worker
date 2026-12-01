import ipaddress
import re
import socket
import threading
import time
from urllib.parse import urlparse, parse_qsl, quote_plus, urlencode, urlunparse

_DNS_CACHE_TTL_SECONDS = 300.0
_DNS_CACHE_MAX_ENTRIES = 2048
_dns_cache: dict[str, tuple[float, set[str]]] = {}
_dns_cache_lock = threading.Lock()


def _resolve_ips_cached(hostname: str) -> set[str]:
    now = time.monotonic()
    with _dns_cache_lock:
        cached = _dns_cache.get(hostname)
        if cached and now - cached[0] < _DNS_CACHE_TTL_SECONDS:
            return cached[1]

    try:
        addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        # One brief retry before failing resolution to tolerate transient local DNS hiccups
        time.sleep(0.05)
        try:
            addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            addr_info = socket.getaddrinfo(hostname, None)

    resolved_ips = {item[4][0].split("%")[0] for item in addr_info if item[4]}
    if resolved_ips:
        with _dns_cache_lock:
            if len(_dns_cache) >= _DNS_CACHE_MAX_ENTRIES:
                # Evict oldest quarter of entries cleanly
                cutoff = sorted(_dns_cache.items(), key=lambda kv: kv[1][0])[: _DNS_CACHE_MAX_ENTRIES // 4]
                for k, _ in cutoff:
                    _dns_cache.pop(k, None)
            _dns_cache[hostname] = (now, resolved_ips)
    return resolved_ips

DEFAULT_GOOGLE_HOME_URL = "https://www.google.com/"
GOOGLE_SEARCH_URL_PREFIX = "https://www.google.com/search?q="

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "host.docker.internal",
}
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa")

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "authorization",
    "key",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "sessionid",
    "sid",
    "jwt",
    "cookie",
    "code",
    "state",
    "oauth_token",
}


def is_ip_blocked(ip_str: str) -> bool:
    """Return True if an IP address is loopback, private, link-local, CGNAT, or otherwise unsafe."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if is_ip_blocked(str(ip_obj.ipv4_mapped)):
            return True

    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NET:
        return True

    return False


def validate_navigation_url(
    raw_url: str,
    allow_about_blank: bool = False,
    resolve_dns: bool = True,
    extra_blocked_hosts: set[str] | None = None,
) -> tuple[bool, str, str]:
    """
    Validate a URL for safe remote-browser navigation or subresource request.
    Returns (is_allowed, normalized_url_or_empty, reason_if_blocked).
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, "", "Empty URL"

    candidate = raw_url.strip()
    if allow_about_blank and candidate == "about:blank":
        return True, "about:blank", ""

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, "", f"Blocked unsupported URL scheme: {scheme or 'none'}"

    if parsed.username or parsed.password:
        return False, "", "URLs with embedded credentials are not allowed"

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return False, "", "URL missing valid hostname"

    if hostname in BLOCKED_HOSTNAMES or any(hostname.endswith(s) for s in BLOCKED_SUFFIXES):
        return False, "", f"Blocked internal/local hostname: {hostname}"

    if extra_blocked_hosts and hostname in extra_blocked_hosts:
        return False, "", f"Blocked restricted hostname: {hostname}"

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        if is_ip_blocked(hostname):
            return False, "", f"Blocked private or restricted IP address: {hostname}"
        return True, candidate, ""
    except ValueError:
        pass

    if resolve_dns:
        try:
            resolved_ips = _resolve_ips_cached(hostname)
        except socket.gaierror:
            return False, "", f"Could not resolve hostname: {hostname}"

        if not resolved_ips:
            return False, "", f"No IP addresses resolved for {hostname}"

        for ip_addr in resolved_ips:
            if is_ip_blocked(ip_addr):
                return False, "", f"Blocked private/loopback/metadata IP resolution ({ip_addr}) for {hostname}"

    return True, candidate, ""


def _looks_like_domain_or_ip(host_port: str) -> bool:
    """Return True if host_port is an IPv4 literal, localhost, or domain with an alphabetic/punycode TLD."""
    if not host_port:
        return False
    host = host_port
    if ":" in host_port and not host_port.startswith("["):
        h, _, port_str = host_port.rpartition(":")
        if port_str.isdigit():
            host = h
        else:
            return False

    lowered = host.lower().rstrip(".")
    if lowered == "localhost":
        return True

    try:
        ipaddress.ip_address(lowered.strip("[]"))
        return True
    except ValueError:
        pass

    if "." not in lowered:
        return False
    labels = lowered.split(".")
    if any(not lbl for lbl in labels):
        return False
    tld = labels[-1]
    # Domain TLDs are >=2 ASCII letters or punycode (xn--...), not numeric decimals like 3.14
    if not (re.fullmatch(r"[a-z]{2,24}", tld) or re.fullmatch(r"xn--[a-z0-9-]{2,}", tld)):
        return False
    return all(re.fullmatch(r"[a-z0-9-]+", lbl) for lbl in labels)


def normalize_user_input_to_url(raw_input: str) -> str:
    """
    Convert user address bar input into a candidate URL.
    Plain search terms are routed to Google Search (https://www.google.com/search?q=...);
    explicit schemes are preserved for strict SSRF validation.
    """
    text = (raw_input or "").strip()
    if not text:
        return DEFAULT_GOOGLE_HOME_URL

    # Preserve explicit schemes so SSRF guard validates/blocks unsafe schemes (e.g. file://, javascript:)
    if "://" in text or text.lower().startswith(("javascript:", "data:", "chrome:", "file:", "ftp:", "about:", "view-source:")):
        return text

    # Domain-like input without spaces (e.g., youtube.com, google.com, en.wikipedia.org/wiki/Python)
    if " " not in text:
        authority = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if _looks_like_domain_or_ip(authority):
            return f"https://{text}"

    # Default search engine: Google Search
    return f"{GOOGLE_SEARCH_URL_PREFIX}{quote_plus(text)}"


def sanitize_history_url(raw_url: str) -> str:
    """Strip credentials, fragments, and sensitive query parameters before storing or broadcasting history."""
    if not raw_url or raw_url == "about:blank":
        return raw_url

    parsed = urlparse(raw_url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return ""

    # Rebuild netloc without userinfo
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host

    # Filter sensitive query keys
    filtered_params = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if k.lower() in SENSITIVE_QUERY_KEYS:
            filtered_params.append((k, "[REDACTED]"))
        else:
            filtered_params.append((k, v))

    clean_query = urlencode(filtered_params)
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, clean_query, ""))
