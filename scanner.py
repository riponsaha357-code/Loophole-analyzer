"""
Website security check orchestrator with strict URL validation.

SSRF hardening: only public http(s) hosts are accepted. Loopback, RFC1918
private ranges, link-local, and cloud metadata endpoints are rejected before
any outbound request is made. Redirect targets are re-validated the same way.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException, SSLError, Timeout

# ---------------------------------------------------------------------------
# SSRF / URL validation
# ---------------------------------------------------------------------------

ALLOWED_SCHEMES = {"http", "https"}

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
}

BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "ow.ly", "rebrand.ly", "cutt.ly", "shorte.st", "adf.ly", "bc.vc",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico"}

POPULAR_BRANDS = {
    "facebook": "facebook.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "instagram": "instagram.com",
    "twitter": "twitter.com",
    "linkedin": "linkedin.com",
    "whatsapp": "whatsapp.com",
    "github": "github.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "chase": "chase.com",
    "zabingo": "zabingosoftwares.com",
    # Indian banking & major services
    "sbi": "onlinesbi.sbi",
    "statebankofindia": "sbi.co.in",
    "hdfc": "hdfcbank.com",
    "hdfcbank": "hdfcbank.com",
    "icici": "icicibank.com",
    "icicibank": "icicibank.com",
    "paytm": "paytm.com",
    "irctc": "irctc.co.in",
    "uidai": "uidai.gov.in",
    "flipkart": "flipkart.com",
    "zomato": "zomato.com",
    "swiggy": "swiggy.com",
}


def _detect_brand_spoofing(hostname: str) -> tuple[bool, str, str]:
    """
    Detect if hostname mimics or typosquats a well-known brand.
    Returns (is_spoof, brand_name, legitimate_domain).
    """
    clean_host = hostname.lower()
    normalized = (
        clean_host.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("@", "a")
        .replace("-", "")
    )

    # Sort by length descending so longer/more specific names match first (e.g. hdfcbank before hdfc)
    for brand, legit_domain in sorted(POPULAR_BRANDS.items(), key=lambda x: len(x[0]), reverse=True):
        if clean_host == legit_domain or clean_host.endswith("." + legit_domain):
            continue

        if brand in clean_host or brand in normalized:
            return True, brand, legit_domain

        typo_patterns = {
            "facebook": ("facbook", "facebok", "fecebook", "faceboook"),
            "google": ("gogle", "googel", "googl"),
            "paypal": ("paypa", "pay-pal", "paypall"),
            "microsoft": ("micosoft", "micrsoft", "mcrosoft"),
            "netflix": ("netflx", "netfix", "netfliix"),
            "amazon": ("amzon", "amazom", "amazone"),
            "apple": ("aple", "appple"),
            "instagram": ("instgram", "instagrm", "instargam"),
            "sbi": ("sbii", "onlinesbii"),
            "hdfc": ("hdfcc", "hdfcbannk"),
            "icici": ("icicii", "icicbank"),
            "paytm": ("paytmm", "peytm"),
            "flipkart": ("flipkrt", "flipcart"),
            "irctc": ("ircttc", "ircct"),
        }.get(brand, ())
        for typo in typo_patterns:
            if typo in clean_host or typo in normalized:
                return True, brand, legit_domain

    return False, "", ""


REQUEST_TIMEOUT = 5
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 256_000
USER_AGENT = "SecurityLoopholeAnalyzer/1.0 (authorized configuration scan)"
DIRECTORY_PATHS = ("/images/", "/uploads/", "/static/")
SENSITIVE_PATHS = (
    "/robots.txt",
    "/.env",
    "/.git/HEAD",
    "/.htaccess",
    "/wp-config.php",
    "/config.php",
    "/.DS_Store",
    "/composer.json",
    "/package.json",
)
LISTING_MARKERS = ("index of /", "directory listing")
ENV_MARKERS = ("app_key=", "secret_key=", "database_url=", "aws_secret", "password=")
VERSIONED_BANNER = re.compile(r"/\d|\s\d+\.\d+")

_session_lock = threading.Lock()
_shared_session: requests.Session | None = None


def get_shared_session() -> requests.Session:
    """Reuse one Session with HTTP/HTTPS connection pooling and a fixed User-Agent."""
    global _shared_session
    with _session_lock:
        if _shared_session is None:
            session = requests.Session()
            session.headers.update(
                {
                    "User-Agent": USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                }
            )
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16, max_retries=0)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            _shared_session = session
        return _shared_session


class URLValidationError(ValueError):
    """Raised when a target URL is malformed or not allowed to be scanned."""


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if the IP must not be contacted (SSRF / internal)."""
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast:
        return True
    if ip.is_reserved or ip.is_unspecified:
        return True
    if getattr(ip, "is_site_local", False):
        return True
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return _is_blocked_ip(ip.ipv4_mapped)
    return any(ip in network for network in BLOCKED_NETWORKS)


def _hostname_looks_numeric_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse hostname as a literal IP if possible (including IPv6 in brackets)."""
    host = hostname.strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def calculate_security_score(summary: dict[str, int]) -> dict[str, Any]:
    """
    Calculate an overall site security score (0-100) and risk label.
    Deductions: High finding = -25, Medium finding = -10, Low finding = -5.
    """
    high = int(summary.get("High", 0))
    medium = int(summary.get("Medium", 0))
    low = int(summary.get("Low", 0))

    deduction = (high * 25) + (medium * 10) + (low * 5)
    score = max(0, min(100, 100 - deduction))

    if score >= 85:
        risk_level = "Low Risk"
        color = "#10b981"
        verdict = "Good Security Posture"
    elif score >= 60:
        risk_level = "Moderate Risk"
        color = "#f59e0b"
        verdict = "Needs Attention"
    else:
        risk_level = "High Risk"
        color = "#ef4444"
        verdict = "Action Required"

    return {
        "score": score,
        "risk_level": risk_level,
        "color": color,
        "verdict": verdict,
    }


def validate_url(raw_url: str, allowed_domains: list[str] | set[str] | None = None) -> str:
    """
    Validate and normalize a scan target.

    Blocks loopback, RFC1918, link-local, metadata hosts, and hosts that
    resolve to those addresses. Redirect destinations must pass this too.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise URLValidationError("A non-empty URL is required.")

    url = raw_url.strip()
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("Only http and https URLs are allowed.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise URLValidationError("URL must include a hostname.")

    if allowed_domains:
        whitelist = {d.strip().lower() for d in allowed_domains if d.strip()}
        if whitelist and hostname not in whitelist and not any(hostname.endswith("." + d) for d in whitelist):
            targets = ", ".join(sorted(whitelist))
            raise URLValidationError(
                f"Target domain '{hostname}' is not in the approved domain whitelist. "
                f"Approved targets: {targets}."
            )

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise URLValidationError("Local and metadata hostnames are not allowed.")

    if parsed.username or parsed.password:
        raise URLValidationError("URLs with embedded credentials are not allowed.")

    literal_ip = _hostname_looks_numeric_ip(hostname)
    if literal_ip is not None and _is_blocked_ip(literal_ip):
        raise URLValidationError("Local, private, and link-local IP addresses are not allowed.")

    try:
        addrinfo = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise URLValidationError(f"Hostname could not be resolved: {hostname}") from exc

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for _, _, _, _, sockaddr in addrinfo:
        try:
            ip_obj = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        resolved_ips.append(ip_obj)
        if _is_blocked_ip(ip_obj):
            raise URLValidationError(
                "Hostname resolves to a blocked address "
                "(loopback, private, link-local, or metadata)."
            )

    if not resolved_ips:
        raise URLValidationError("Hostname did not resolve to a usable IP address.")

    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _result(
    check_name: str,
    status: str,
    severity: str,
    evidence: str,
    remediation: str,
) -> dict[str, str]:
    """Build a uniform check result dict."""
    return {
        "check_name": check_name,
        "status": status,
        "severity": severity,
        "evidence": evidence,
        "remediation": remediation,
    }


def _error_result(check_name: str, evidence: str) -> dict[str, str]:
    """Connection/scan error — not treated as a confirmed vulnerability."""
    return _result(
        check_name=check_name,
        status="Error",
        severity="Info",
        evidence=evidence,
        remediation="Retry the scan when the host is reachable. An error or timeout is not proof of a vulnerability.",
    )


def _https_availability_request(https_url: str) -> requests.Response:
    """HEAD first; on 405 or failure, GET with stream=True (5s timeout, User-Agent)."""
    url = validate_url(https_url)
    session = get_shared_session()
    try:
        response = session.head(
            url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        if response.status_code != 405:
            return response
        response.close()
    except (Timeout, SSLError, RequestException, OSError):
        pass
    return session.get(
        url,
        timeout=REQUEST_TIMEOUT,
        stream=True,
        allow_redirects=False,
    )


def _https_request_succeeded(response: requests.Response) -> bool:
    """HTTPS is available if status is 200-399, or 403 (Forbidden) / 405 (Method Not Allowed) from WAF/bot filters."""
    return (200 <= response.status_code < 400) or response.status_code in (403, 405)


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _safe_request(url: str, method: str = "GET", include_body: bool = True) -> requests.Response:
    """
    Send a read-only request. Each hop is re-validated to block SSRF via redirects.
    """
    current = validate_url(url)
    session = get_shared_session()

    for _ in range(MAX_REDIRECTS + 1):
        response = session.request(
            method=method.upper(),
            url=current,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
        )
        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise URLValidationError("Redirect response was missing a Location header.")
            nxt = urljoin(current, location)
            current = validate_url(nxt)
            continue

        if include_body:
            raw = response.raw.read(MAX_BODY_BYTES + 1, decode_content=True)
            response._content = raw[:MAX_BODY_BYTES]
            if hasattr(response, "_content_consumed"):
                response._content_consumed = True
        else:
            response._content = b""
        return response

    raise URLValidationError("Too many redirects or redirect target was blocked.")


def _get_home(url: str) -> requests.Response:
    try:
        return _safe_request(url, method="GET", include_body=True)
    except (Timeout, SSLError, RequestException, URLValidationError, OSError):
        # HEAD fallback is not useful here; callers handle GET failures.
        raise


# ---------------------------------------------------------------------------
# Security checks
# ---------------------------------------------------------------------------


def check_https_availability(url: str) -> dict[str, str]:
    """Check whether the site is reachable over HTTPS (HEAD, then GET on 405/failure)."""
    parsed = urlparse(url)
    host = parsed.netloc
    https_url = f"https://{host}/"

    try:
        response = _https_availability_request(https_url)
        ok = _https_request_succeeded(response)
        if parsed.scheme != "https":
            if ok:
                return _result(
                    "HTTPS Availability",
                    "Fail",
                    "Medium",
                    f"Submitted URL uses http://. HTTPS is reachable at {https_url} (status {response.status_code}).",
                    "Redirect all HTTP traffic to HTTPS and submit the https:// URL.",
                )
            return _result(
                "HTTPS Availability",
                "Fail",
                "Medium",
                f"Submitted URL uses http://. HTTPS probe to {https_url} returned status {response.status_code}.",
                "Serve the site exclusively over TLS and redirect HTTP to HTTPS.",
            )
        if ok:
            status_desc = f"status {response.status_code}"
            if response.status_code in (403, 405):
                status_desc += " (WAF / bot restriction detected on HTTPS connection)"
            return _result(
                "HTTPS Availability",
                "Pass",
                "Info",
                f"HTTPS responded with {status_desc} for {https_url}.",
                "Continue serving the site exclusively over HTTPS.",
            )
        return _result(
            "HTTPS Availability",
            "Fail",
            "Medium",
            f"HTTPS returned status {response.status_code} for {https_url}.",
            "Serve the site exclusively over TLS and ensure HTTPS responds successfully.",
        )
    except SSLError as exc:
        return _result(
            "HTTPS Availability",
            "Fail",
            "Medium",
            f"HTTPS connection failed TLS validation: {exc}",
            "Install a valid TLS certificate and enable HTTPS correctly.",
        )
    except Timeout:
        return _result(
            "HTTPS Availability",
            "Fail",
            "Medium",
            f"HTTPS request to {https_url} timed out after {REQUEST_TIMEOUT}s.",
            "Ensure port 443 is reachable and the TLS service responds promptly.",
        )
    except (RequestException, URLValidationError, OSError) as exc:
        return _result(
            "HTTPS Availability",
            "Fail",
            "Medium",
            f"HTTPS request failed: {exc}",
            "Serve the site exclusively over TLS and redirect HTTP to HTTPS.",
        )


check_https = check_https_availability


def check_ssl_certificate(url: str) -> dict[str, str]:
    """Inspect TLS certificate expiry and negotiated TLS protocol version via ssl/socket on port 443."""
    host = urlparse(url).hostname
    if not host:
        return _error_result("SSL Certificate", "No hostname available for certificate inspection.")

    tls_version = "TLS"
    cipher_info = None

    def _read_cert(context: ssl.SSLContext) -> dict:
        nonlocal tls_version, cipher_info
        with socket.create_connection((host, 443), timeout=REQUEST_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                tls_version = ssock.version() or "TLS"
                cipher_info = ssock.cipher()
                return ssock.getpeercert()

    verify_error = None
    cert = None
    try:
        cert = _read_cert(ssl.create_default_context())
    except ssl.SSLError as exc:
        verify_error = str(exc)
        try:
            insecure = ssl._create_unverified_context()
            cert = _read_cert(insecure)
        except (ssl.SSLError, OSError, TimeoutError, socket.timeout) as inner:
            return _result(
                "SSL Certificate",
                "Fail",
                "High",
                f"TLS handshake failed: {verify_error or inner}",
                "Install a valid, publicly trusted certificate that matches the hostname.",
            )
    except (OSError, TimeoutError, socket.timeout, socket.gaierror) as exc:
        return _error_result("SSL Certificate", f"Could not connect to {host}:443 ({exc}).")

    if not cert or "notAfter" not in cert:
        return _error_result("SSL Certificate", "Certificate was retrieved but no notAfter date was present.")

    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
    now = datetime.now(timezone.utc)
    remaining = expires - now
    subject = cert.get("subject", ())
    cn = ""
    for item in subject:
        for key, value in item:
            if key == "commonName":
                cn = value

    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        return _result(
            "SSL Certificate",
            "Fail",
            "High",
            f"Server negotiated obsolete/insecure protocol version: {tls_version}. Vulnerable to cryptographic downgrade attacks.",
            "Disable TLS 1.0 and 1.1; enforce TLS 1.2 and TLS 1.3 on your web server / load balancer.",
        )

    if verify_error:
        return _result(
            "SSL Certificate",
            "Fail",
            "High",
            f"Certificate is not trusted or failed verification ({verify_error}). notAfter={expires.strftime('%Y-%m-%d %H:%M UTC')}.",
            "Use a certificate issued by a trusted CA that matches the hostname.",
        )

    if remaining.total_seconds() <= 0:
        return _result(
            "SSL Certificate",
            "Fail",
            "High",
            f"Certificate for {cn or host} expired on {expires.strftime('%Y-%m-%d %H:%M UTC')}.",
            "Renew the TLS certificate immediately.",
        )

    if "notBefore" in cert:
        try:
            not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), tz=timezone.utc)
            if now < not_before:
                return _result(
                    "SSL Certificate",
                    "Fail",
                    "High",
                    f"Certificate for {cn or host} is not yet active (valid from {not_before.strftime('%Y-%m-%d %H:%M UTC')}).",
                    "Install an active, currently valid TLS certificate.",
                )
        except Exception:
            pass

    cipher_name = cipher_info[0] if cipher_info else "Standard"
    days_left = max(0, remaining.days)
    hours_left = max(0, int(remaining.total_seconds() // 3600))
    time_left_str = f"{days_left} day(s)" if days_left > 0 else f"{hours_left} hour(s)"

    if remaining <= timedelta(days=30):
        return _result(
            "SSL Certificate",
            "Warning",
            "Low",
            f"Certificate for {cn or host} is valid but approaching expiration on {expires.strftime('%Y-%m-%d %H:%M UTC')} "
            f"({time_left_str} remaining, Protocol: {tls_version}, Cipher: {cipher_name}).",
            "Plan and automate TLS certificate renewal before the expiration date.",
        )

    return _result(
        "SSL Certificate",
        "Pass",
        "Info",
        f"Certificate for {cn or host} is valid until {expires.strftime('%Y-%m-%d %H:%M UTC')} "
        f"({days_left} day(s) remaining, Protocol: {tls_version}, Cipher: {cipher_name}).",
        "Keep monitoring certificate expiry and automate renewal.",
    )


def check_security_headers(url: str) -> dict[str, str]:
    """Look for CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control."""
    try:
        response = _get_home(url)
    except Timeout:
        return _error_result("Security Headers", "Request timed out while fetching headers.")
    except SSLError as exc:
        return _error_result("Security Headers", f"TLS error while fetching headers: {exc}")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("Security Headers", f"Could not fetch headers: {exc}")

    headers = {k.lower(): v for k, v in response.headers.items()}
    expected = (
        ("content-security-policy", "Content-Security-Policy", "default-src 'self'", True),
        ("strict-transport-security", "Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload", True),
        ("x-frame-options", "X-Frame-Options", "SAMEORIGIN", True),
        ("x-content-type-options", "X-Content-Type-Options", "nosniff", False),
        ("referrer-policy", "Referrer-Policy", "strict-origin-when-cross-origin", False),
        ("permissions-policy", "Permissions-Policy", "camera=(), microphone=(), geolocation=()", False),
        ("cache-control", "Cache-Control", "no-store, max-age=0", False),
    )

    missing_lines = []
    present_lines = []
    essential_missing = False
    for key, label, recommended, essential in expected:
        value = (headers.get(key) or "").strip()
        if value:
            present_lines.append(f"- {label}: {value}")
        else:
            missing_lines.append(f"- {label} (recommended: {recommended})")
            if essential:
                essential_missing = True

    if not missing_lines:
        return _result(
            "Security Headers",
            "Pass",
            "Info",
            "All reviewed security headers are present:\n" + "\n".join(present_lines),
            "Review header values periodically; presence alone does not guarantee a strong policy.",
        )

    evidence = (
        "Missing Headers:\n"
        + "\n".join(missing_lines)
        + "\n\nPresent Headers:\n"
        + ("\n".join(present_lines) if present_lines else "- none")
    )
    remediation = (
        "Add the missing headers at the reverse proxy or origin. Starting values:\n"
        "Apache (.htaccess):\n"
        "Header always set Content-Security-Policy \"default-src 'self'\"\n"
        "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n"
        "Header always set X-Frame-Options \"SAMEORIGIN\"\n"
        "Header always set X-Content-Type-Options \"nosniff\"\n"
        "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
        "Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"\n"
        "Header always set Cache-Control \"no-store, max-age=0\"\n\n"
        "Nginx:\n"
        "add_header Content-Security-Policy \"default-src 'self'\" always;\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
        "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n"
        "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
        "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n"
        "add_header Cache-Control \"no-store, max-age=0\" always;\n\n"
        "Cloudflare (Transform Rules -> Modify Response Header, or Page Rules):\n"
        "Set static: Content-Security-Policy = default-src 'self'\n"
        "Set static: Strict-Transport-Security = max-age=31536000; includeSubDomains; preload\n"
        "Set static: X-Frame-Options = SAMEORIGIN\n"
        "Set static: X-Content-Type-Options = nosniff\n"
        "Set static: Referrer-Policy = strict-origin-when-cross-origin\n"
        "Set static: Permissions-Policy = camera=(), microphone=(), geolocation=()\n"
        "Set static: Cache-Control = no-store, max-age=0\n"
        "Tighten CSP to match your real scripts, styles, and CDNs before using report-only then enforce."
    )
    return _result(
        "Security Headers",
        "Fail",
        "Medium" if essential_missing else "Low",
        evidence,
        remediation,
    )


def check_cookie_security(url: str) -> dict[str, str]:
    """Review Set-Cookie flags (Secure, HttpOnly, SameSite)."""
    try:
        response = _get_home(url)
    except Timeout:
        return _error_result("Cookie Security", "Request timed out while fetching cookies.")
    except SSLError as exc:
        return _error_result("Cookie Security", f"TLS error while fetching cookies: {exc}")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("Cookie Security", f"Could not fetch cookies: {exc}")

    raw_headers = getattr(response.raw, "headers", None)
    cookie_headers = []
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        cookie_headers = raw_headers.getlist("Set-Cookie")
    if not cookie_headers:
        single = response.headers.get("Set-Cookie")
        if single:
            cookie_headers = [single]

    if not cookie_headers:
        return _result(
            "Cookie Security",
            "Pass",
            "Info",
            "No Set-Cookie headers were returned on the scanned response.",
            "When cookies are used, set Secure, HttpOnly, and SameSite=Lax or Strict.",
        )

    issues = []
    worst = "Info"
    rank = {"Info": 0, "Low": 1, "Medium": 2, "High": 3}
    https = urlparse(url).scheme == "https"

    for header in cookie_headers:
        parts = [p.strip() for p in header.split(";") if p.strip()]
        name = parts[0].split("=", 1)[0] or "(unnamed)"
        flags = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        missing_flags = []
        if https and "secure" not in flags:
            missing_flags.append(("Secure", "Medium"))
        if "httponly" not in flags:
            missing_flags.append(("HttpOnly", "Medium"))
        if "samesite" not in flags:
            missing_flags.append(("SameSite", "Low"))
        if missing_flags:
            labels = ", ".join(f"{flag} ({sev})" for flag, sev in missing_flags)
            issues.append(f"{name}: missing {labels}")
            for _, sev in missing_flags:
                if rank[sev] > rank[worst]:
                    worst = sev

    if issues:
        return _result(
            "Cookie Security",
            "Fail",
            worst,
            "Cookie flag issues (names only; values omitted): " + "; ".join(issues),
            "Mark session cookies Secure, HttpOnly, and SameSite=Lax or Strict.",
        )

    return _result(
        "Cookie Security",
        "Pass",
        "Info",
        f"Reviewed {len(cookie_headers)} Set-Cookie header(s); Secure, HttpOnly, and SameSite were present.",
        "Keep cookie flags on any new session cookies.",
    )


def check_server_disclosure(url: str) -> dict[str, str]:
    """Flag Server / X-Powered-By headers that expose exact versions."""
    try:
        response = _get_home(url)
    except Timeout:
        return _error_result("Server Disclosure", "Request timed out while fetching server headers.")
    except SSLError as exc:
        return _error_result("Server Disclosure", f"TLS error while fetching server headers: {exc}")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("Server Disclosure", f"Could not fetch server headers: {exc}")

    server = response.headers.get("Server", "").strip()
    powered = response.headers.get("X-Powered-By", "").strip()
    leaks = []
    for label, value in (("Server", server), ("X-Powered-By", powered)):
        if value and VERSIONED_BANNER.search(value):
            leaks.append(f"{label}: {value}")

    if leaks:
        return _result(
            "Server Disclosure",
            "Fail",
            "Low",
            "Version details exposed: " + "; ".join(leaks),
            "Remove or genericize Server and X-Powered-By so exact product versions are not public.",
        )

    observed = []
    if server:
        observed.append(f"Server={server} (no exact version pattern)")
    if powered:
        observed.append(f"X-Powered-By={powered} (no exact version pattern)")
    evidence = "; ".join(observed) if observed else "No Server or X-Powered-By header was present."
    return _result(
        "Server Disclosure",
        "Pass",
        "Info",
        evidence,
        "Avoid adding detailed software versions to HTTP banners.",
    )


def check_directory_listing(url: str) -> dict[str, str]:
    """Detect open directory indexes on a small approved path list."""
    origin = _origin(url)
    exposed = []
    errors = []

    for path in DIRECTORY_PATHS:
        target = urljoin(origin + "/", path.lstrip("/"))
        if not target.endswith("/"):
            target += "/"
        try:
            response = _safe_request(target, method="GET", include_body=True)
        except Timeout:
            errors.append(f"{path}: timeout")
            continue
        except SSLError as exc:
            errors.append(f"{path}: TLS error ({exc})")
            continue
        except (RequestException, URLValidationError, OSError) as exc:
            errors.append(f"{path}: {exc}")
            continue

        if response.status_code != 200:
            continue
        body = response.text[:8000].lower()
        if any(marker in body for marker in LISTING_MARKERS):
            exposed.append(f"{path} (status 200, listing marker found)")

    if exposed:
        return _result(
            "Directory Listing",
            "Fail",
            "High",
            "Directory listing indicators on: " + ", ".join(exposed),
            "Disable autoindex / directory browsing on the web server.",
        )

    extra = f" Unreachable paths: {'; '.join(errors)}" if errors and len(errors) == len(DIRECTORY_PATHS) else ""
    if extra:
        return _error_result("Directory Listing", "Could not complete directory listing checks." + extra)

    return _result(
        "Directory Listing",
        "Pass",
        "Info",
        f"No listing markers found on approved test paths: {', '.join(DIRECTORY_PATHS)}.",
        "Keep directory browsing disabled.",
    )


def check_sensitive_files(url: str) -> dict[str, str]:
    """Probe a limited list of approved paths with read-only GET requests."""
    origin = _origin(url)
    high_findings = []
    robots_note = None
    errors = []

    for path in SENSITIVE_PATHS:
        target = urljoin(origin + "/", path.lstrip("/"))
        try:
            response = _safe_request(target, method="GET", include_body=True)
        except Timeout:
            errors.append(f"{path}: timeout")
            continue
        except SSLError as exc:
            errors.append(f"{path}: TLS error ({exc})")
            continue
        except (RequestException, URLValidationError, OSError) as exc:
            errors.append(f"{path}: {exc}")
            continue

        status = response.status_code
        snippet = response.text[:4000]
        lowered = snippet.lower()

        if path == "/robots.txt":
            if status == 200 and snippet.strip():
                robots_note = "robots.txt is publicly readable (common; not treated as a secret)."
            continue

        if path == "/.env" and status == 200:
            if any(marker in lowered for marker in ENV_MARKERS) or re.search(
                r"^[A-Z0-9_]+=.+$", snippet, re.MULTILINE
            ):
                high_findings.append("/.env returned 200 with environment-style key=value content (values not stored).")
            continue

        if path == "/.git/HEAD" and status == 200:
            if lowered.startswith("ref:") or re.match(r"^[0-9a-f]{40}\s*$", snippet.strip(), re.I):
                high_findings.append("/.git/HEAD returned 200 with git HEAD content.")
            continue

        if path == "/.htaccess" and status == 200:
            if any(k in lowered for k in ("rewriteengine", "authname", "order allow,deny", "deny from")):
                high_findings.append("/.htaccess returned 200 with web server configuration rules.")
            continue

        if path in ("/wp-config.php", "/config.php") and status == 200:
            if any(k in lowered for k in ("db_name", "db_password", "mysqli_connect", "database")):
                high_findings.append(f"{path} returned 200 with database connection directives.")
            continue

        if path == "/.DS_Store" and status == 200:
            if len(response.content) > 10 and (b"\x00\x00\x00\x01Bud1" in response.content or b"DSDB" in response.content):
                high_findings.append("/.DS_Store exposed directory structure metadata.")
            continue

        if path in ("/composer.json", "/package.json") and status == 200:
            if any(k in lowered for k in ("dependencies", "require", "devDependencies")):
                high_findings.append(f"{path} exposed backend dependency & framework details.")
            continue

    if high_findings:
        extra = f" {robots_note}" if robots_note else ""
        return _result(
            "Sensitive Files",
            "Fail",
            "High",
            " ".join(high_findings) + extra,
            "Block public access to .git, .env, backups, and other configuration files.",
        )

    if errors and len(errors) == len(SENSITIVE_PATHS):
        return _error_result("Sensitive Files", "Could not complete sensitive-file checks: " + "; ".join(errors))

    evidence = "No sensitive config files were confirmed on approved test paths (e.g. /.env, /.git/HEAD, /wp-config.php)."
    if robots_note:
        evidence = robots_note + " " + evidence
    return _result(
        "Sensitive Files",
        "Pass",
        "Info",
        evidence,
        "Keep configuration and VCS files outside the web root.",
    )


def check_mixed_content(url: str) -> dict[str, str]:
    """Find HTTP subresources on an HTTPS page."""
    if urlparse(url).scheme != "https":
        return _result(
            "Mixed Content",
            "Error",
            "Info",
            "Mixed-content check skipped because the target URL is not HTTPS.",
            "Serve the page over HTTPS, then load all subresources over HTTPS.",
        )

    try:
        response = _get_home(url)
    except Timeout:
        return _error_result("Mixed Content", "Request timed out while fetching HTML.")
    except SSLError as exc:
        return _error_result("Mixed Content", f"TLS error while fetching HTML: {exc}")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("Mixed Content", f"Could not fetch HTML: {exc}")

    content_type = response.headers.get("Content-Type", "").lower()
    if "html" not in content_type and not response.text.lstrip().lower().startswith("<"):
        return _result(
            "Mixed Content",
            "Pass",
            "Info",
            f"Response does not appear to be HTML (Content-Type: {content_type or 'unknown'}).",
            "Load all scripts, styles, and images over HTTPS on HTML pages.",
        )

    soup = BeautifulSoup(response.text, "html.parser")
    mixed = []
    selectors = (("img", "src"), ("script", "src"), ("link", "href"))
    for tag_name, attr in selectors:
        for tag in soup.find_all(tag_name):
            value = (tag.get(attr) or "").strip()
            if value.lower().startswith("http://"):
                mixed.append(f"<{tag_name} {attr}={value}>")
            if len(mixed) >= 8:
                break
        if len(mixed) >= 8:
            break

    if mixed:
        return _result(
            "Mixed Content",
            "Fail",
            "Medium",
            "HTTP subresources on an HTTPS page: " + "; ".join(mixed[:8]),
            "Load all scripts, styles, images, and APIs over HTTPS.",
        )

    return _result(
        "Mixed Content",
        "Pass",
        "Info",
        "No http:// img/script/link subresources were found in the HTML.",
        "Keep all subresources on HTTPS.",
    )




def check_js_injection_xss(url: str) -> dict[str, str]:
    """
    JS Injection & XSS Protection Check:
    1. Analyzes response headers for Content-Security-Policy script-src rules.
    2. Flags unsafe directives: 'unsafe-inline', 'unsafe-eval', or wildcard '*'.
       ('unsafe-inline' and 'unsafe-eval' are treated as Low/Medium advisory notices).
    3. Inspects HTML DOM for inline <script> tags lacking nonce/hash integrity controls.
    """
    try:
        response = _get_home(url)
    except Timeout:
        return _error_result("JS Injection & XSS Protection", "Request timed out while checking XSS headers.")
    except SSLError as exc:
        return _error_result("JS Injection & XSS Protection", f"TLS error while checking XSS headers: {exc}")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("JS Injection & XSS Protection", f"Could not fetch HTML: {exc}")

    headers = {k.lower(): v for k, v in response.headers.items()}
    csp = headers.get("content-security-policy", "")
    content_type = headers.get("content-type", "").lower()
    xss_issues = []
    has_high_risk = False
    has_medium_risk = False

    # Check CSP script execution restrictions
    if not csp:
        xss_issues.append("Missing Content-Security-Policy header to restrict script execution contexts.")
        has_medium_risk = True
    else:
        lowered_csp = csp.lower()
        if "script-src *" in lowered_csp or "default-src *" in lowered_csp:
            xss_issues.append("CSP script-src uses wildcard (*), allowing external script injection from any domain.")
            has_high_risk = True
        if "unsafe-inline" in lowered_csp:
            xss_issues.append("CSP includes 'unsafe-inline' advisory notice: allows inline script execution without nonce verification.")
            has_medium_risk = True
        if "unsafe-eval" in lowered_csp:
            xss_issues.append("CSP includes 'unsafe-eval' advisory notice: permits dynamic code evaluation (eval / Function).")

    # Check DOM for unvetted inline scripts
    if "html" in content_type or response.text.lstrip().lower().startswith("<"):
        soup = BeautifulSoup(response.text[:120_000], "html.parser")
        inline_scripts = []
        for s in soup.find_all("script"):
            if not s.get("src") and s.string and len(s.string.strip()) > 0:
                if not s.get("nonce") and not s.get("integrity"):
                    inline_scripts.append(s.string.strip()[:60].replace("\n", " "))
                    if len(inline_scripts) >= 3:
                        break
        if inline_scripts and not csp:
            xss_issues.append(f"Detected {len(inline_scripts)} unvetted inline script(s) lacking CSP nonce/hash controls.")
            has_high_risk = True
        elif inline_scripts and "unsafe-inline" in csp.lower():
            xss_issues.append(f"Detected {len(inline_scripts)} inline script(s) relying on 'unsafe-inline'.")

    if xss_issues:
        if has_high_risk:
            severity = "High"
        elif has_medium_risk:
            severity = "Medium"
        else:
            severity = "Low"

        return _result(
            "JS Injection & XSS Protection",
            "Fail",
            severity,
            "XSS & CSP observations: " + " | ".join(xss_issues),
            "Define a strict Content-Security-Policy. Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or hashes for legitimate inline scripts.",
        )

    return _result(
        "JS Injection & XSS Protection",
        "Pass",
        "Info",
        "Strict CSP script-src policy in place without unsafe-inline, unsafe-eval, or wildcard permissions.",
        "Maintain strict script-src and avoid dynamic inline execution.",
    )


check_xss = check_js_injection_xss


def check_url_masking_shortener(url: str) -> dict[str, str]:
    """
    URL Masking, Brand Spoofing & Shortener Detection:
    1. Detects known URL shortening services (bit.ly, tinyurl.com, etc.).
    2. Identifies brand lookalike / typosquatting / domain spoofing (e.g. faceb00k.com, login-paypal.com).
    3. Detects userinfo authority masking (@ symbol) and multi-hop redirection chains.
    4. Safely traces redirect hops while enforcing SSRF protection.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    # 1. Check for embedded userinfo / authority masking (e.g. https://google.com@evil.com)
    if parsed.username or "@" in (parsed.netloc or ""):
        return _result(
            "URL Masking & Shortener Detection",
            "Fail",
            "High",
            f"URL authority masking detected: target URL '{url}' embeds userinfo '@' symbol which can mislead users about the actual destination host '{hostname}'.",
            "Do not accept URLs with embedded userinfo (@ symbol) for security assessments or user redirection.",
        )

    # 2. Check for brand lookalike / typosquatting
    is_spoof, brand, legit_domain = _detect_brand_spoofing(hostname)
    if is_spoof:
        return _result(
            "URL Masking & Shortener Detection",
            "Fail",
            "High",
            f"Suspected brand lookalike / domain spoofing: Hostname '{hostname}' mimics legitimate brand '{brand}' (official domain: '{legit_domain}').",
            f"Confirm target ownership. Legitimate service operates under '{legit_domain}'. Avoid entering credentials on lookalike domains.",
        )

    is_shortener = hostname in SHORTENER_DOMAINS or any(hostname.endswith("." + s) for s in SHORTENER_DOMAINS)

    # 3. Safely probe redirect chain without exposing SSRF
    session = get_shared_session()
    hops = []
    current = validate_url(url)

    try:
        for hop_idx in range(MAX_REDIRECTS + 1):
            resp = session.head(current, timeout=REQUEST_TIMEOUT, allow_redirects=False)
            if resp.is_redirect or resp.is_permanent_redirect:
                location = resp.headers.get("Location")
                if not location:
                    break
                nxt = urljoin(current, location)
                hops.append((resp.status_code, nxt))
                current = validate_url(nxt)  # SSRF validation on every hop
            else:
                break
    except Exception:
        pass

    if is_shortener:
        unmasked = hops[-1][1] if hops else "Unknown"
        return _result(
            "URL Masking & Shortener Detection",
            "Fail",
            "Medium",
            f"Target uses known URL shortener service ({hostname}). Unmasked destination: {unmasked} across {len(hops)} hop(s).",
            "Avoid using URL shorteners for production services; submit direct, canonical domain URLs for assessment.",
        )

    # Check for cross-domain redirect masking
    if hops:
        final_dest = hops[-1][1]
        final_host = (urlparse(final_dest).hostname or "").lower()
        if final_host and final_host != hostname:
            is_subdomain = final_host.endswith("." + hostname) or hostname.endswith("." + final_host)
            if not is_subdomain:
                return _result(
                    "URL Masking & Shortener Detection",
                    "Fail",
                    "Medium",
                    f"Cross-domain redirection masking detected: Target '{hostname}' redirects to a different domain '{final_host}' ({len(hops)} hop(s)).",
                    "Ensure redirects point to canonical endpoints within the same verified organization.",
                )

    if len(hops) >= 3:
        dest = hops[-1][1]
        return _result(
            "URL Masking & Shortener Detection",
            "Fail",
            "Low",
            f"Detected deep redirection chain ({len(hops)} hops) terminating at {dest}. Multiple hops may indicate redirection masking.",
            "Minimize redirect chains and configure canonical endpoints directly.",
        )

    return _result(
        "URL Masking & Shortener Detection",
        "Pass",
        "Info",
        f"Domain '{hostname}' is direct (canonical). No URL shortener masking, brand lookalike, or excessive redirection observed ({len(hops)} hop(s)).",
        "Direct domain resolution confirmed.",
    )


check_url_masking = check_url_masking_shortener


def check_image_sticker_params(url: str) -> dict[str, str]:
    """
    Image & Sticker Parameter Analysis:
    1. Inspects query parameters for embedded image/sticker URLs or file references.
    2. Checks HTML body references for external third-party image/sticker CDN hotlinking.
    3. Evaluates if parameter values reference insecure external image assets (SSRF/leakage risk).
    """
    parsed = urlparse(url)
    query_params = parse_qs(parsed.query)

    flagged_params = []
    for param_name, values in query_params.items():
        lowered_name = param_name.lower()
        is_img_param = any(keyword in lowered_name for keyword in ("img", "image", "pic", "sticker", "photo", "avatar", "icon", "banner"))
        for v in values:
            v_lower = v.lower()
            has_img_ext = any(v_lower.endswith(ext) or (ext + "?") in v_lower for ext in IMAGE_EXTENSIONS)
            has_url = v_lower.startswith("http://") or v_lower.startswith("https://")
            if (is_img_param and (has_url or has_img_ext)) or (has_url and has_img_ext):
                flagged_params.append(f"{param_name}={v[:80]}")

    # Inspect response body for hotlinked/insecure images
    insecure_body_imgs = []
    try:
        resp = _get_home(url)
        content_type = resp.headers.get("Content-Type", "").lower()
        if "html" in content_type or resp.text.lstrip().lower().startswith("<"):
            soup = BeautifulSoup(resp.text[:100_000], "html.parser")
            for img in soup.find_all("img"):
                src = (img.get("src") or "").strip()
                if src.lower().startswith("http://"):
                    insecure_body_imgs.append(src[:80])
                    if len(insecure_body_imgs) >= 3:
                        break
    except Exception:
        pass

    if flagged_params:
        return _result(
            "Image & Sticker Parameter Analysis",
            "Fail",
            "Medium",
            f"Query parameters contain direct external image/sticker URL references: {', '.join(flagged_params[:4])}. Potential Server-Side Request Forgery (SSRF) or parameter tampering vector.",
            "Avoid accepting direct external image URLs in parameters. Use asset identifiers, server-side whitelists, or proxy image fetching securely.",
        )

    if insecure_body_imgs:
        return _result(
            "Image & Sticker Parameter Analysis",
            "Fail",
            "Low",
            f"Detected unencrypted http:// image asset references: {', '.join(insecure_body_imgs)}.",
            "Ensure all referenced image assets, stickers, and icons are served over HTTPS.",
        )

    return _result(
        "Image & Sticker Parameter Analysis",
        "Pass",
        "Info",
        "No dangerous image/sticker URL parameters or insecure media embeds detected.",
        "Continue validating asset paths and avoid direct external URL fetching.",
    )


def check_cors_misconfiguration(url: str) -> dict[str, str]:
    """
    CORS Misconfiguration Check:
    1. Analyzes Cross-Origin Resource Sharing (CORS) headers from target endpoint.
    2. Sends a safe read-only probe with an external Origin header.
    3. Detects wildcard Access-Control-Allow-Origin (*), null origin reflection,
       and dangerous combinations with Access-Control-Allow-Credentials: true.
    """
    try:
        session = get_shared_session()
        target = validate_url(url)
        test_origin = "https://evil-cors-test.com"

        resp = session.get(
            target,
            headers={"Origin": test_origin},
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
        )
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except Timeout:
        return _error_result("CORS Misconfiguration", "Request timed out while checking CORS headers.")
    except SSLError as exc:
        return _error_result("CORS Misconfiguration", f"TLS error while checking CORS headers: {exc}")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("CORS Misconfiguration", f"Could not complete CORS probe: {exc}")

    acao = resp_headers.get("access-control-allow-origin", "").strip()
    acac = resp_headers.get("access-control-allow-credentials", "").strip().lower()

    if not acao:
        return _result(
            "CORS Misconfiguration",
            "Pass",
            "Info",
            "No Access-Control-Allow-Origin header returned. Default same-origin policy is enforced.",
            "Maintain restrictive cross-origin policies for sensitive endpoints.",
        )

    # 1. Arbitrary origin reflection + credentials
    if (acao == test_origin or acao.lower() == test_origin.lower()) and acac == "true":
        return _result(
            "CORS Misconfiguration",
            "Fail",
            "High",
            f"Critical CORS vulnerability: Server dynamically reflects arbitrary Origin ({acao}) with Access-Control-Allow-Credentials: true. Allows cross-origin authenticated data exfiltration.",
            "Do not dynamically reflect the request Origin when Access-Control-Allow-Credentials is true. Restrict allowed origins to an explicit, verified whitelist.",
        )

    # 2. Arbitrary origin reflection without credentials
    if acao == test_origin or acao.lower() == test_origin.lower():
        return _result(
            "CORS Misconfiguration",
            "Fail",
            "Medium",
            f"Server dynamically reflects arbitrary Origin ({acao}) in Access-Control-Allow-Origin.",
            "Validate and whitelist origins instead of trusting arbitrary Origin headers.",
        )

    # 3. Wildcard with credentials
    if acao == "*" and acac == "true":
        return _result(
            "CORS Misconfiguration",
            "Fail",
            "High",
            "Misconfigured CORS: Access-Control-Allow-Origin is '*' combined with Access-Control-Allow-Credentials: true.",
            "Remove wildcard origin when credentials are required and specify trusted domain origins.",
        )

    # 4. Null origin allowed
    if acao.lower() == "null":
        return _result(
            "CORS Misconfiguration",
            "Fail",
            "Medium",
            "Access-Control-Allow-Origin is set to 'null'. Can be abused via sandboxed iframes or data: URIs.",
            "Avoid setting Access-Control-Allow-Origin to 'null'. Explicitly whitelist authorized domains.",
        )

    # 5. Wildcard * alone
    if acao == "*":
        return _result(
            "CORS Misconfiguration",
            "Fail",
            "Low",
            "Overly permissive CORS: Access-Control-Allow-Origin is set to '*' (wildcard). Any external domain can read responses from this endpoint.",
            "If this endpoint serves private, user-specific, or internal data, restrict Access-Control-Allow-Origin to specific trusted domains.",
        )

    return _result(
        "CORS Misconfiguration",
        "Pass",
        "Info",
        f"CORS header is configured with specific origin: {acao}.",
        "Ensure whitelisted origins remain restricted and audited.",
    )


check_cors = check_cors_misconfiguration


def check_http_to_https_redirect(url: str) -> dict[str, str]:
    """
    HTTP to HTTPS Redirect Enforcement:
    Verifies that requests to the plain http:// port automatically redirect to https://.
    """
    parsed = urlparse(url)
    host = parsed.netloc
    http_url = f"http://{host}/"

    session = get_shared_session()
    try:
        resp = session.get(http_url, timeout=REQUEST_TIMEOUT, allow_redirects=False, stream=True)
        if resp.is_redirect or resp.is_permanent_redirect:
            location = resp.headers.get("Location", "")
            target_parsed = urlparse(urljoin(http_url, location))
            if target_parsed.scheme == "https":
                return _result(
                    "HTTP to HTTPS Redirect",
                    "Pass",
                    "Info",
                    f"HTTP port enforces redirect to HTTPS: {http_url} -> {location} (status {resp.status_code}).",
                    "Maintain 301/308 permanent redirect from HTTP to HTTPS.",
                )
            return _result(
                "HTTP to HTTPS Redirect",
                "Fail",
                "Medium",
                f"HTTP port redirects to non-HTTPS destination: {http_url} -> {location} (status {resp.status_code}).",
                "Configure HTTP port 80 to redirect directly to https://.",
            )

        return _result(
            "HTTP to HTTPS Redirect",
            "Fail",
            "Medium",
            f"Plain HTTP connection at {http_url} responded with status {resp.status_code} without redirecting to HTTPS.",
            "Enforce automatic 301 redirect from HTTP to HTTPS across all web server endpoints.",
        )
    except Timeout:
        return _error_result("HTTP to HTTPS Redirect", f"HTTP probe to {http_url} timed out after {REQUEST_TIMEOUT}s.")
    except (RequestException, URLValidationError, OSError) as exc:
        return _result(
            "HTTP to HTTPS Redirect",
            "Pass",
            "Info",
            f"Plain HTTP port is not serving unencrypted traffic ({exc}). Only HTTPS is active.",
            "Continue serving web traffic strictly over HTTPS.",
        )


check_redirect = check_http_to_https_redirect


def check_http_methods(url: str) -> dict[str, str]:
    """
    Dangerous HTTP Methods (OPTIONS Probe):
    Sends an OPTIONS request to inspect enabled HTTP verbs (TRACE, TRACK, PUT, DELETE, etc.).
    """
    try:
        session = get_shared_session()
        target = validate_url(url)
        resp = session.options(target, timeout=REQUEST_TIMEOUT, allow_redirects=False)
        allow_header = resp.headers.get("Allow", "") or resp.headers.get("Public", "")

        if not allow_header:
            return _result(
                "Dangerous HTTP Methods",
                "Pass",
                "Info",
                f"OPTIONS request returned status {resp.status_code} with no public Allow header exposed.",
                "Keep unnecessary HTTP methods disabled.",
            )

        allowed_methods = [m.strip().upper() for m in allow_header.split(",") if m.strip()]
        dangerous_found = [m for m in allowed_methods if m in ("TRACE", "TRACK", "PUT", "DELETE")]

        if "TRACE" in dangerous_found or "TRACK" in dangerous_found:
            return _result(
                "Dangerous HTTP Methods",
                "Fail",
                "High",
                f"Dangerous HTTP methods enabled: {', '.join(dangerous_found)} in Allow header: '{allow_header}'. Enables Cross-Site Tracing (XST) cookie exfiltration.",
                "Disable TRACE and TRACK methods in web server configuration (TraceEnable Off in Apache).",
            )
        elif dangerous_found:
            return _result(
                "Dangerous HTTP Methods",
                "Fail",
                "Medium",
                f"Potentially risky HTTP methods enabled on target: {', '.join(dangerous_found)} (Allow: '{allow_header}').",
                "Restrict PUT, DELETE, and administrative HTTP methods to authenticated, authorized API endpoints only.",
            )

        return _result(
            "Dangerous HTTP Methods",
            "Pass",
            "Info",
            f"Standard HTTP methods permitted: {', '.join(allowed_methods)}.",
            "Keep HTTP method execution restricted to standard read/write operations.",
        )
    except Timeout:
        return _error_result("Dangerous HTTP Methods", "OPTIONS request timed out.")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("Dangerous HTTP Methods", f"Could not complete OPTIONS request: {exc}")


check_methods = check_http_methods


def check_subresource_integrity(url: str) -> dict[str, str]:
    """
    Subresource Integrity (SRI) Check:
    Inspects HTML for external <script> tags loaded from third-party CDNs without integrity hashes.
    """
    try:
        resp = _get_home(url)
    except Timeout:
        return _error_result("Subresource Integrity (SRI)", "Request timed out while fetching HTML for SRI inspection.")
    except (RequestException, URLValidationError, OSError) as exc:
        return _error_result("Subresource Integrity (SRI)", f"Could not fetch HTML: {exc}")

    content_type = resp.headers.get("Content-Type", "").lower()
    if "html" not in content_type and not resp.text.lstrip().lower().startswith("<"):
        return _result(
            "Subresource Integrity (SRI)",
            "Pass",
            "Info",
            f"Response does not contain HTML content (Content-Type: {content_type or 'unknown'}).",
            "Ensure external scripts include integrity hashes.",
        )

    soup = BeautifulSoup(resp.text[:150_000], "html.parser")
    target_host = (urlparse(url).hostname or "").lower()

    unprotected_scripts = []
    for s in soup.find_all("script"):
        src = (s.get("src") or "").strip()
        if not src:
            continue
        parsed_src = urlparse(src)
        src_host = (parsed_src.hostname or "").lower()
        if src_host and src_host != target_host and not s.get("integrity"):
            unprotected_scripts.append(src[:80])
            if len(unprotected_scripts) >= 5:
                break

    if unprotected_scripts:
        return _result(
            "Subresource Integrity (SRI)",
            "Fail",
            "Low",
            f"Detected {len(unprotected_scripts)} external script(s) loaded without SRI integrity hashes: {', '.join(unprotected_scripts)}.",
            "Add cryptographic integrity hashes (e.g. integrity='sha384-...') and crossorigin='anonymous' to third-party CDN scripts.",
        )

    return _result(
        "Subresource Integrity (SRI)",
        "Pass",
        "Info",
        "No unprotected external third-party scripts lacking SRI integrity hashes were detected.",
        "Maintain SRI hashes for all external CDN assets.",
    )


check_sri = check_subresource_integrity


SECURITY_CHECKS = (
    check_https_availability,
    check_ssl_certificate,
    check_security_headers,
    check_cookie_security,
    check_server_disclosure,
    check_directory_listing,
    check_sensitive_files,
    check_mixed_content,
    check_js_injection_xss,
    check_url_masking_shortener,
    check_image_sticker_params,
    check_cors_misconfiguration,
    check_http_to_https_redirect,
    check_http_methods,
    check_subresource_integrity,
)


def run_all_checks(target_url: str, progress_callback=None) -> list[dict[str, str]]:
    """Run all 15 security checks concurrently. One failed thread does not block the others."""
    findings: list[dict[str, str] | None] = [None] * len(SECURITY_CHECKS)
    completed_count = 0
    lock = threading.Lock()

    def _run_one(check):
        nonlocal completed_count
        try:
            res = check(target_url)
        except Exception as exc:  # noqa: BLE001
            label = getattr(check, "__name__", "security_check").replace("_", " ").title()
            res = _error_result(label, f"Check stopped on an unexpected error: {exc}")
        finally:
            if progress_callback:
                with lock:
                    completed_count += 1
                    try:
                        progress_callback(completed_count, len(SECURITY_CHECKS))
                    except Exception:
                        pass
        return res

    with ThreadPoolExecutor(max_workers=len(SECURITY_CHECKS)) as executor:
        future_map = {
            executor.submit(_run_one, check): index
            for index, check in enumerate(SECURITY_CHECKS)
        }
        for future in as_completed(future_map):
            index = future_map[future]
            try:
                findings[index] = future.result()
            except Exception as exc:  # noqa: BLE001
                check = SECURITY_CHECKS[index]
                label = getattr(check, "__name__", "security_check").replace("_", " ").title()
                findings[index] = _error_result(label, f"Check thread failed: {exc}")

    return [item for item in findings if item is not None]


def run_scan(raw_url: str, progress_callback=None, allowed_domains: list[str] | set[str] | None = None) -> dict:
    """Validate the URL, run all security checks, and return a report payload."""
    url = validate_url(raw_url, allowed_domains=allowed_domains)
    findings = run_all_checks(url, progress_callback=progress_callback)

    summary = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for finding in findings:
        severity = finding.get("severity", "Info").title()
        if severity in summary:
            summary[severity] += 1
        else:
            summary["Info"] += 1

    security_score = calculate_security_score(summary)

    return {
        "url": url,
        "findings": findings,
        "summary": summary,
        "security_score": security_score,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
