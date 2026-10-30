"""
Module 1 — Web Recon Agent (Deep Inch-by-Inch)
Fetches the target's homepage and extracts:
- Server banner and HTTP response headers
- Full Security Headers Compliance Audit (HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy)
- Cookie Security Audit (HttpOnly, Secure, SameSite, Cookie classification)
- Allowed HTTP Methods probe (OPTIONS verb)
- Technology and framework fingerprints (frontend, backend, CMS)
- WAF / CDN / Reverse Proxy detection
- Deep TLS certificate cryptographic details, SAN domains, and expiry analysis
"""
import re
import ssl
import socket
import urllib.request
import urllib.error
from datetime import datetime, timezone
from urllib.parse import urlparse

TECH_SIGNATURES = [
    ("X-Powered-By", None, "header"),
    ("Server", None, "header"),
    (r'name=["\']generator["\']\s+content=["\']([^"\']+)', None, "meta"),
    (r'wp-content|wp-includes', "WordPress", "body"),
    (r'/sites/default/files|Drupal.settings', "Drupal", "body"),
    (r'Joomla!', "Joomla", "body"),
    (r'react(?:-dom)?[.\-]|_reactListening', "React", "body"),
    (r'ng-version|angular|ng-app', "Angular", "body"),
    (r'__NEXT_DATA__', "Next.js", "body"),
    (r'__NUXT__', "Nuxt.js", "body"),
    (r'vue(?:\.js)?', "Vue.js", "body"),
    (r'svelte', "Svelte", "body"),
    (r'jquery(?:-[\d.]+)?\.min\.js|jquery\.js', "jQuery", "body"),
    (r'bootstrap(?:\.min)?\.(?:css|js)', "Bootstrap", "body"),
    (r'tailwind', "Tailwind CSS", "body"),
    (r'laravel_session|XSRF-TOKEN', "Laravel (PHP)", "cookie"),
    (r'csrftoken|django', "Django (Python)", "cookie_or_header"),
    (r'express|connect\.sid', "Express (Node.js)", "cookie_or_header"),
    (r'fastapi', "FastAPI (Python)", "cookie_or_header"),
    (r'flask', "Flask (Python)", "cookie_or_header"),
    (r'spring|jsessionid', "Spring Boot (Java)", "cookie_or_header"),
    (r'asp\.net|__viewstate', "ASP.NET Core (C#)", "cookie_or_header"),
    (r'_rails_session', "Ruby on Rails", "cookie"),
]

WAF_SIGNATURES = {
    "Cloudflare": ["cf-ray", "__cfduid", "cf-cache-status", "cloudflare"],
    "AWS WAF / CloudFront": ["x-amz-cf-id", "x-amz-cf-pop", "cloudfront", "awselb"],
    "Akamai": ["akamai", "x-akamai", "akamaighost", "x-akamai-transformed"],
    "Sucuri": ["x-sucuri-id", "sucuri", "x-sucuri-cache"],
    "Imperva / Incapsula": ["incap_ses", "visid_incap", "x-iinfo", "imperva"],
    "F5 BIG-IP": ["bigipserver", "f5-", "x-cnection"],
    "Fastly": ["fastly", "x-fastly"],
    "Varnish": ["x-varnish", "varnish"],
    "ModSecurity": ["mod_security", "modsecurity"],
}

JWT_PATTERN = re.compile(r'^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$')
SESSION_COOKIE_NAMES = {
    "phpsessid", "jsessionid", "connect.sid", "asp.net_sessionid",
    "sessionid", "session", "sid", "_session_id", "laravel_session", "session_id"
}


def _classify_cookie(name: str, value: str) -> str:
    name_l = name.lower()
    if JWT_PATTERN.match(value or ""):
        return "JWT"
    if name_l in SESSION_COOKIE_NAMES or "sess" in name_l or name_l.endswith(".sid") or name_l == "sid":
        return "Session ID"
    if name_l in ("csrftoken", "csrf_token", "xsrf-token", "x-csrf-token") or "csrf" in name_l:
        return "CSRF Token"
    if name_l in ("_ga", "_gid", "_fbp", "_gcl_au") or name_l.startswith("_ga"):
        return "Analytics/Tracking"
    if name_l in ("logged_in", "auth", "authenticated", "token", "access_token"):
        return "Auth Flag"
    return "Other"


def _parse_cookies(headers) -> list:
    cookies = []
    raw_cookies = []
    if hasattr(headers, "get_all"):
        raw_cookies = headers.get_all("Set-Cookie") or []
    elif hasattr(headers, "getlist"):
        raw_cookies = headers.getlist("Set-Cookie") or []
    elif headers.get("Set-Cookie"):
        raw_cookies = [headers["Set-Cookie"]]

    for raw in raw_cookies:
        if not raw or not isinstance(raw, str):
            continue
        parts = raw.split(";")
        first = parts[0].strip()
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        name = name.strip()
        value = value.strip()
        attrs = [a.strip() for a in parts[1:]]

        http_only = any(a.lower() == "httponly" for a in attrs)
        secure = any(a.lower() == "secure" for a in attrs)
        same_site = next((a.split("=")[1].strip() for a in attrs if a.lower().startswith("samesite")), None)
        max_age = next((a.split("=")[1].strip() for a in attrs if a.lower().startswith("max-age")), None)
        domain = next((a.split("=")[1].strip() for a in attrs if a.lower().startswith("domain")), None)

        # Risk flag assessment
        flags = []
        if not http_only:
            flags.append("Missing HttpOnly (XSS risk)")
        if not secure:
            flags.append("Missing Secure flag (Cleartext interception risk)")
        if not same_site or same_site.lower() == "none" and not secure:
            flags.append("Permissive SameSite (CSRF exposure)")

        cookie_type = _classify_cookie(name, value)
        cookies.append({
            "name": name,
            "type": cookie_type,
            "http_only": http_only,
            "secure": secure,
            "same_site": same_site or "Not set",
            "max_age": max_age or "Session",
            "domain": domain or "Host-only",
            "security_flags": flags,
            "value_preview": (value[:28] + "...") if len(value) > 28 else value,
        })
    return cookies


def _detect_waf(headers_dict: dict, body_sample: str) -> list:
    hits = set()
    blob = (" ".join(f"{k}:{v}" for k, v in headers_dict.items()) + " " + body_sample).lower()
    for name, sigs in WAF_SIGNATURES.items():
        if any(sig in blob for sig in sigs):
            hits.add(name)
    return sorted(hits)


def _detect_tech(headers_dict: dict, body: str) -> list:
    found = set()
    server = headers_dict.get("Server") or headers_dict.get("server")
    if server:
        found.add(server)
    x_pow = headers_dict.get("X-Powered-By") or headers_dict.get("x-powered-by")
    if x_pow:
        found.add(x_pow)

    for pattern, label, kind in TECH_SIGNATURES:
        if kind == "meta":
            m = re.search(pattern, body, re.I)
            if m:
                found.add(m.group(1))
        elif kind == "body":
            if re.search(pattern, body, re.I):
                found.add(label)
        elif kind == "cookie_or_header":
            header_str = " ".join(f"{k}:{v}" for k, v in headers_dict.items())
            if re.search(pattern, header_str, re.I) or re.search(pattern, body, re.I):
                found.add(label)
        elif kind == "cookie":
            set_cookie = headers_dict.get("Set-Cookie", "") or headers_dict.get("set-cookie", "")
            if re.search(pattern, set_cookie, re.I):
                found.add(label)

    return sorted(found)


def _audit_security_headers(headers_dict: dict) -> dict:
    h_lower = {k.lower(): v for k, v in headers_dict.items()}

    checks = []
    score = 100

    # 1. HSTS
    hsts = h_lower.get("strict-transport-security")
    if hsts:
        has_subdomains = "includesubdomains" in hsts.lower()
        has_preload = "preload" in hsts.lower()
        checks.append({
            "header": "Strict-Transport-Security",
            "present": True,
            "status": "PASS",
            "value": hsts,
            "recommendation": "Well configured." if has_subdomains else "Add 'includeSubDomains' and 'preload' for optimal protection.",
        })
    else:
        score -= 20
        checks.append({
            "header": "Strict-Transport-Security",
            "present": False,
            "status": "FAIL",
            "value": "Missing",
            "recommendation": "Enforce HTTPS with 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.",
        })

    # 2. CSP
    csp = h_lower.get("content-security-policy")
    if csp:
        is_unsafe = "unsafe-inline" in csp or "unsafe-eval" in csp
        status = "WARN" if is_unsafe else "PASS"
        if is_unsafe:
            score -= 10
        checks.append({
            "header": "Content-Security-Policy",
            "present": True,
            "status": status,
            "value": (csp[:80] + "...") if len(csp) > 80 else csp,
            "recommendation": "Avoid 'unsafe-inline' / 'unsafe-eval' to eliminate XSS vectors." if is_unsafe else "Strict CSP enforced.",
        })
    else:
        score -= 25
        checks.append({
            "header": "Content-Security-Policy",
            "present": False,
            "status": "FAIL",
            "value": "Missing",
            "recommendation": "Deploy a restrictive CSP to prevent Cross-Site Scripting (XSS) and data injection attacks.",
        })

    # 3. X-Frame-Options
    xfo = h_lower.get("x-frame-options")
    if xfo:
        checks.append({
            "header": "X-Frame-Options",
            "present": True,
            "status": "PASS",
            "value": xfo,
            "recommendation": "Clickjacking protection active.",
        })
    else:
        score -= 15
        checks.append({
            "header": "X-Frame-Options",
            "present": False,
            "status": "FAIL",
            "value": "Missing",
            "recommendation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' to protect against UI redressing / clickjacking.",
        })

    # 4. X-Content-Type-Options
    xcto = h_lower.get("x-content-type-options")
    if xcto and "nosniff" in xcto.lower():
        checks.append({
            "header": "X-Content-Type-Options",
            "present": True,
            "status": "PASS",
            "value": xcto,
            "recommendation": "MIME-sniffing protection verified.",
        })
    else:
        score -= 15
        checks.append({
            "header": "X-Content-Type-Options",
            "present": False,
            "status": "FAIL",
            "value": xcto or "Missing",
            "recommendation": "Set 'X-Content-Type-Options: nosniff' to block MIME confusion attacks.",
        })

    # 5. Referrer-Policy
    rp = h_lower.get("referrer-policy")
    if rp:
        checks.append({
            "header": "Referrer-Policy",
            "present": True,
            "status": "PASS",
            "value": rp,
            "recommendation": "Referrer leak protections active.",
        })
    else:
        score -= 10
        checks.append({
            "header": "Referrer-Policy",
            "present": False,
            "status": "WARN",
            "value": "Missing",
            "recommendation": "Set 'Referrer-Policy: strict-origin-when-cross-origin' to prevent URL parameter leakage.",
        })

    # 6. Permissions-Policy
    pp = h_lower.get("permissions-policy") or h_lower.get("feature-policy")
    if pp:
        checks.append({
            "header": "Permissions-Policy",
            "present": True,
            "status": "PASS",
            "value": (pp[:60] + "...") if len(pp) > 60 else pp,
            "recommendation": "Browser hardware APIs restricted.",
        })
    else:
        score -= 10
        checks.append({
            "header": "Permissions-Policy",
            "present": False,
            "status": "WARN",
            "value": "Missing",
            "recommendation": "Set 'Permissions-Policy: camera=(), microphone=(), geolocation=()' to restrict browser APIs.",
        })

    # 7. Information Leakage
    leaks = []
    if "server" in h_lower:
        val = h_lower["server"]
        if re.search(r'[\d.]+', val):
            leaks.append(f"Server discloses version: {val}")
    if "x-powered-by" in h_lower:
        leaks.append(f"X-Powered-By discloses stack: {h_lower['x-powered-by']}")
    if "x-aspnet-version" in h_lower:
        leaks.append(f"X-AspNet-Version discloses runtime: {h_lower['x-aspnet-version']}")

    score = max(0, min(100, score))
    grade = "A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 50 else ("D" if score >= 35 else "F")))

    return {
        "score": score,
        "grade": grade,
        "checks": checks,
        "information_leaks": leaks,
        "total_checked": len(checks),
        "passed": sum(1 for c in checks if c["status"] == "PASS"),
        "failed": sum(1 for c in checks if c["status"] == "FAIL"),
        "warnings": sum(1 for c in checks if c["status"] == "WARN"),
    }


def _probe_options_methods(base_url: str, timeout: int = 4) -> dict:
    try:
        req = urllib.request.Request(base_url, method="OPTIONS", headers={"User-Agent": "Module1-Recon/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            allow = resp.headers.get("Allow") or resp.headers.get("Public") or ""
            methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
            dangerous = [m for m in methods if m in ("PUT", "DELETE", "TRACE", "CONNECT")]
            return {
                "probed": True,
                "allowed_methods": methods if methods else ["GET", "HEAD", "OPTIONS"],
                "dangerous_methods": dangerous,
                "trace_enabled": "TRACE" in methods,
            }
    except Exception:
        return {
            "probed": False,
            "allowed_methods": ["GET", "HEAD"],
            "dangerous_methods": [],
            "trace_enabled": False,
        }


def _tls_cert(hostname: str, port: int = 443, timeout: int = 5) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                days_left = (not_after - datetime.now(timezone.utc)).days
                return {
                    "subject_cn": subject.get("commonName"),
                    "issuer_org": issuer.get("organizationName") or issuer.get("commonName") or "Unknown Issuer",
                    "valid_from": str(not_before.date()),
                    "valid_until": str(not_after.date()),
                    "days_until_expiry": days_left,
                    "expiring_soon": days_left < 30,
                    "san_domains": sans,
                    "san_count": len(sans),
                    "tls_version": ssock.version(),
                    "cipher_suite": cipher[0] if cipher else "Unknown",
                    "cipher_bits": cipher[2] if cipher else None,
                }
    except Exception as e:
        return {"error": str(e)}


def analyze(url: str) -> dict:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    hostname = parsed.hostname
    scheme = parsed.scheme or "https"
    base_url = f"{scheme}://{hostname}"
    result = {
        "target": base_url,
        "hostname": hostname,
        "scheme": scheme,
    }

    try:
        req = urllib.request.Request(
            f"{base_url}{parsed.path or '/'}",
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"}
        )
        with urllib.request.urlopen(req, timeout=9) as resp:
            headers_obj = resp.headers
            headers_dict = dict(headers_obj.items())
            body = resp.read(250_000).decode(errors="ignore")

        result["status_code"] = resp.status
        result["headers"] = headers_dict
        result["server_banner"] = headers_dict.get("Server") or headers_dict.get("server") or "Not disclosed"
        result["cookies"] = _parse_cookies(headers_obj)
        result["technologies"] = _detect_tech(headers_dict, body)
        result["waf_detected"] = _detect_waf(headers_dict, body)
        result["security_headers_audit"] = _audit_security_headers(headers_dict)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        result["error"] = str(e)
        return result

    # HTTP Methods probe
    result["http_methods"] = _probe_options_methods(base_url)

    # SSL / TLS inspection
    if scheme == "https":
        result["ssl_certificate"] = _tls_cert(hostname)

    return result
