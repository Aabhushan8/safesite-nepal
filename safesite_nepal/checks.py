"""Passive security-header and cookie checks.

SafeSite Nepal makes exactly one normal HTTP(S) request to the URL you give
it — the same request a browser makes — and grades what the server sends
back. It does not scan ports, brute-force paths, or probe for vulnerabilities.
Only check sites you own or have permission to test.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    check: str
    status: str  # "pass", "warn", or "fail"
    detail: str
    fix: str = ""


@dataclass
class Report:
    url: str
    final_url: str
    status_code: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0-100. Pass = full points, warn = half, fail = none."""
        if not self.findings:
            return 0
        points = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
        earned = sum(points[f.status] for f in self.findings)
        return round(100 * earned / len(self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 40:
            return "D"
        return "F"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "score": self.score,
            "grade": self.grade,
            "findings": [
                {
                    "check": f.check,
                    "status": f.status,
                    "detail": f.detail,
                    "fix": f.fix,
                }
                for f in self.findings
            ],
        }


def _header(headers: dict, name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _hsts_max_age(value: str) -> int | None:
    """Extract max-age (seconds) from an STS header value, or None.

    Directives are `;`-separated; names are case-insensitive and the value
    may be quoted. Per RFC 6797 a policy without a valid max-age is ignored
    by browsers, so anything unparseable returns None.
    """
    for directive in value.split(";"):
        name, sep, raw = directive.partition("=")
        if sep and name.strip().lower() == "max-age":
            raw = raw.strip().strip('"')
            return int(raw) if raw.isdigit() else None
    return None


def _cookie_attributes(cookie: str) -> tuple[str, dict[str, str | None]]:
    """Split one Set-Cookie value into (name, attributes).

    The first ``;``-separated segment is the ``name=value`` pair; every
    later segment is an attribute, either a flag (``Secure``) or a
    ``name=value`` pair (``SameSite=Lax``). Attribute names are
    case-insensitive, so they are returned lower-cased; a flag's value
    is None. Parsing this way — instead of searching the whole string —
    means a cookie *named* ``secure_token`` or a value containing the
    word "httponly" cannot masquerade as the real flags.
    """
    segments = cookie.split(";")
    name = segments[0].split("=", 1)[0].strip()
    attributes: dict[str, str | None] = {}
    for segment in segments[1:]:
        attr_name, sep, attr_value = segment.partition("=")
        attr_name = attr_name.strip().lower()
        if attr_name:
            attributes[attr_name] = attr_value.strip() if sep else None
    return name, attributes


def evaluate(url: str, final_url: str, status_code: int, headers: dict) -> Report:
    """Grade a response. `headers` maps header names to values; a
    `set-cookie` value may contain several cookies separated by newlines."""
    report = Report(url=url, final_url=final_url, status_code=status_code)
    add = report.findings.append

    # HTTPS
    if final_url.lower().startswith("https://"):
        add(Finding("https", "pass", "Site is served over HTTPS."))
    else:
        add(Finding(
            "https", "fail",
            "Site is served over plain HTTP — traffic can be read or changed in transit.",
            "Get a free TLS certificate (e.g. Let's Encrypt) and redirect HTTP to HTTPS.",
        ))

    # HSTS (only meaningful over HTTPS). Presence alone is not enough:
    # max-age=0 switches HSTS off, and a short max-age leaves long windows
    # where browsers will happily fall back to HTTP. 180 days is the
    # threshold Mozilla Observatory uses for a passing policy.
    hsts = _header(headers, "strict-transport-security")
    if hsts:
        max_age = _hsts_max_age(hsts)
        if max_age is None:
            add(Finding(
                "hsts", "warn",
                f"Strict-Transport-Security has no readable max-age ({hsts}) — browsers will ignore it.",
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ))
        elif max_age == 0:
            add(Finding(
                "hsts", "warn",
                "Strict-Transport-Security max-age=0 disables HSTS — browsers may still try HTTP first.",
                "Set a long max-age: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            ))
        elif max_age < 15552000:  # 180 days
            add(Finding(
                "hsts", "warn",
                f"Strict-Transport-Security max-age is only {max_age} seconds "
                f"(~{max_age // 86400} day{'s' if max_age // 86400 != 1 else ''}) "
                "— too short to protect returning visitors.",
                "Raise it to at least 15552000 (180 days), ideally 31536000 (one year).",
            ))
        else:
            add(Finding("hsts", "pass", f"Strict-Transport-Security is set ({hsts})."))
    elif final_url.lower().startswith("https://"):
        add(Finding(
            "hsts", "warn",
            "No Strict-Transport-Security header — browsers may still try HTTP first.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        ))

    # Content-Security-Policy. A report-only policy is a useful drafting
    # step, but browsers only *report* violations of it — they block
    # nothing — so on its own it must warn, not pass (and not read as
    # "no CSP", which would send the owner looking for a header they
    # already send). Report-only alongside an enforced policy is fine:
    # that is how a stricter draft is tested before enforcing it.
    csp = _header(headers, "content-security-policy")
    csp_report_only = _header(headers, "content-security-policy-report-only")
    if csp and csp.strip():
        lowered = csp.lower()
        if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
            add(Finding(
                "csp", "warn",
                "Content-Security-Policy allows unsafe-inline/unsafe-eval, which weakens XSS protection.",
                "Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes for inline scripts.",
            ))
        else:
            add(Finding("csp", "pass", "Content-Security-Policy is set."))
    elif csp_report_only and csp_report_only.strip():
        add(Finding(
            "csp", "warn",
            "Only Content-Security-Policy-Report-Only is set — browsers "
            "report violations but do not block anything, so injected "
            "scripts would still run.",
            "Once the reports look clean, send the same policy as an "
            "enforcing Content-Security-Policy header (you can keep a "
            "stricter draft in report-only alongside it).",
        ))
    else:
        add(Finding(
            "csp", "fail",
            "No Content-Security-Policy — injected scripts would run unrestricted.",
            "Start with: Content-Security-Policy: default-src 'self' and relax only what breaks.",
        ))

    # X-Content-Type-Options
    xcto = _header(headers, "x-content-type-options")
    if xcto and xcto.strip().lower() == "nosniff":
        add(Finding("x-content-type-options", "pass", "X-Content-Type-Options: nosniff is set."))
    else:
        add(Finding(
            "x-content-type-options", "warn",
            "Missing X-Content-Type-Options: nosniff — browsers may MIME-sniff uploads into scripts.",
            "Add: X-Content-Type-Options: nosniff",
        ))

    # Clickjacking protection. Only the *enforced* CSP counts here:
    # frame-ancestors in a report-only policy is ignored by browsers.
    xfo = _header(headers, "x-frame-options")
    frame_ancestors = csp and "frame-ancestors" in csp.lower()
    if xfo or frame_ancestors:
        add(Finding("clickjacking", "pass", "Framing is restricted (X-Frame-Options or CSP frame-ancestors)."))
    else:
        add(Finding(
            "clickjacking", "warn",
            "No X-Frame-Options or CSP frame-ancestors — the site can be framed by attackers (clickjacking).",
            "Add: X-Frame-Options: SAMEORIGIN (or frame-ancestors 'self' in your CSP).",
        ))

    # Referrer-Policy
    if _header(headers, "referrer-policy"):
        add(Finding("referrer-policy", "pass", "Referrer-Policy is set."))
    else:
        add(Finding(
            "referrer-policy", "warn",
            "No Referrer-Policy — full URLs may leak to third-party sites.",
            "Add: Referrer-Policy: strict-origin-when-cross-origin",
        ))

    # Permissions-Policy
    if _header(headers, "permissions-policy"):
        add(Finding("permissions-policy", "pass", "Permissions-Policy is set."))
    else:
        add(Finding(
            "permissions-policy", "warn",
            "No Permissions-Policy — embedded content can request camera/mic/location by default.",
            "Add e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        ))

    # Cookies. Attributes are parsed properly (see _cookie_attributes):
    # a substring search would pass a cookie merely *named* secure_token.
    # SameSite also needs a real value — browsers ignore an unrecognised
    # one, and SameSite=None without Secure is rejected outright, so the
    # cookie silently never gets stored.
    raw_cookies = _header(headers, "set-cookie")
    if raw_cookies:
        cookies = [c.strip() for c in raw_cookies.split("\n") if c.strip()]
        problems = []
        for cookie in cookies:
            name, attributes = _cookie_attributes(cookie)
            missing = []
            if "secure" not in attributes:
                missing.append("Secure")
            if "httponly" not in attributes:
                missing.append("HttpOnly")
            if "samesite" not in attributes:
                missing.append("SameSite")
            if missing:
                problems.append(f"{name} missing {', '.join(missing)}")
            if "samesite" in attributes:
                samesite = (attributes["samesite"] or "").lower()
                if samesite not in ("lax", "strict", "none"):
                    shown = attributes["samesite"] or "(no value)"
                    problems.append(
                        f"{name} has invalid SameSite value {shown!r} "
                        "— browsers ignore it"
                    )
                elif samesite == "none" and "secure" not in attributes:
                    problems.append(
                        f"{name} sets SameSite=None without Secure "
                        "— browsers reject that cookie"
                    )
        if problems:
            add(Finding(
                "cookies", "warn",
                "Cookie flags incomplete: " + "; ".join(problems) + ".",
                "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.",
            ))
        else:
            add(Finding("cookies", "pass", "All cookies set Secure, HttpOnly and SameSite."))

    # Server version disclosure
    server = _header(headers, "server")
    powered = _header(headers, "x-powered-by")
    disclosed = [v for v in (server, powered) if v and any(ch.isdigit() for ch in v)]
    if disclosed:
        add(Finding(
            "version-disclosure", "warn",
            f"Server reveals version details ({'; '.join(disclosed)}) — helps attackers pick exploits.",
            "Hide or genericise Server / X-Powered-By headers in your server config.",
        ))
    else:
        add(Finding("version-disclosure", "pass", "No server version details disclosed."))

    return report
