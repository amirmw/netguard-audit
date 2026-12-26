"""Core defensive auditing logic for TLS certificates, HTTP headers, and exposure probes."""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

SECURITY_HEADERS: Tuple[Tuple[str, int, str], ...] = (
    ("strict-transport-security", 18, "Enforces HTTPS and protects against SSL stripping"),
    ("content-security-policy", 20, "Mitigates XSS and unauthorized script injection"),
    ("x-content-type-options", 12, "Prevents MIME-sniffing vulnerabilities"),
    ("x-frame-options", 12, "Defends against clickjacking attacks"),
    ("referrer-policy", 10, "Controls leakage of sensitive URL parameters"),
    ("permissions-policy", 10, "Restricts unused browser hardware APIs"),
)

EXPOSURE_PROBES: Tuple[str, ...] = (
    "/.env",
    "/.git/HEAD",
    "/server-status",
)


@dataclass
class Finding:
    check: str
    passed: bool
    weight: int
    detail: str


@dataclass
class AuditReport:
    target: str
    status_code: int
    tls_version: Optional[str] = None
    cert_days_remaining: Optional[int] = None
    score: int = 0
    grade: str = "F"
    findings: List[Finding] = field(default_factory=list)
    exposed_paths: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def compute_grade(score: int) -> str:
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def inspect_tls(hostname: str, port: int = 443, timeout: float = 5.0) -> Tuple[Optional[str], Optional[int]]:
    """Connects over TLS to inspect protocol version and certificate expiry days."""
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            version = tls_sock.version()
            cert = tls_sock.getpeercert()
            not_after = cert.get("notAfter") if cert else None
            days_left: Optional[int] = None
            if not_after:
                expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expires - datetime.now(timezone.utc)).days
            return version, days_left


def _open_connection(scheme: str, host: str, port: Optional[int], timeout: float) -> http.client.HTTPConnection:
    if scheme == "https":
        return http.client.HTTPSConnection(host, port or 443, timeout=timeout)
    return http.client.HTTPConnection(host, port or 80, timeout=timeout)


def check_sensitive_exposures(
    scheme: str,
    host: str,
    port: Optional[int],
    timeout: float = 5.0,
) -> List[str]:
    """Checks common unintended configuration paths on an authorized host."""
    exposed: List[str] = []
    for path in EXPOSURE_PROBES:
        conn = _open_connection(scheme, host, port, timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": "NetGuard-Audit/1.0"})
            resp = conn.getresponse()
            body = resp.read(256)
            if resp.status == 200 and not body.lstrip().lower().startswith((b"<!doctype", b"<html")):
                exposed.append(path)
        except OSError:
            continue
        finally:
            conn.close()
    return exposed


def evaluate_headers(headers: Dict[str, str], check_probes: bool = False) -> Tuple[int, List[Finding]]:
    """Scores normalized response headers without network I/O."""
    normalized = {k.lower(): v for k, v in headers.items()}
    findings: List[Finding] = []
    score = 0

    for name, weight, description in SECURITY_HEADERS:
        value = normalized.get(name, "").strip()
        if name == "x-content-type-options":
            passed = value.lower() == "nosniff"
        else:
            passed = bool(value)
        if passed:
            score += weight
        findings.append(
            Finding(
                check=f"header:{name}",
                passed=passed,
                weight=weight,
                detail=value if passed else f"Missing ({description})",
            )
        )

    if check_probes:
        score += 18
        findings.append(
            Finding(
                check="exposure:probes",
                passed=True,
                weight=18,
                detail="No accidental .env / .git / server-status files exposed",
            )
        )
    return min(score, 100), findings


def audit_target(url: str, timeout: float = 6.0, skip_exposures: bool = False) -> AuditReport:
    """Runs TLS, HTTP header, and optional sensitive exposure checks against an authorized URL."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    if not parsed.hostname:
        raise ValueError(f"Invalid target URL: {url}")

    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port
    target_path = parsed.path or "/"

    tls_version: Optional[str] = None
    cert_days: Optional[int] = None
    if scheme == "https":
        tls_version, cert_days = inspect_tls(host, port or 443, timeout=timeout)

    conn = _open_connection(scheme, host, port, timeout)
    try:
        conn.request("GET", target_path, headers={"User-Agent": "NetGuard-Audit/1.0"})
        resp = conn.getresponse()
        resp.read(1024)
        status_code = resp.status
        header_map = {k.lower(): v for k, v in resp.getheaders()}
    finally:
        conn.close()

    exposed: List[str] = []
    if not skip_exposures:
        exposed = check_sensitive_exposures(scheme, host, port, timeout=timeout)

    score, findings = evaluate_headers(header_map, check_probes=(not exposed and not skip_exposures))

    if exposed:
        findings.append(
            Finding(
                check="exposure:probes",
                passed=False,
                weight=18,
                detail=f"Exposed sensitive path(s): {', '.join(exposed)}",
            )
        )
    elif skip_exposures:
        score = min(score + 18, 100)

    if scheme == "https" and tls_version in ("TLSv1.2", "TLSv1.3") and (cert_days is None or cert_days > 7):
        findings.append(
            Finding(
                check="tls:protocol",
                passed=True,
                weight=0,
                detail=f"{tls_version}, {cert_days}d remaining",
            )
        )
    elif scheme == "http":
        score = max(0, score - 25)
        findings.append(
            Finding(
                check="tls:protocol",
                passed=False,
                weight=0,
                detail="Plaintext HTTP target (HTTPS strongly recommended)",
            )
        )

    return AuditReport(
        target=parsed.geturl(),
        status_code=status_code,
        tls_version=tls_version,
        cert_days_remaining=cert_days,
        score=score,
        grade=compute_grade(score),
        findings=findings,
        exposed_paths=exposed,
    )
