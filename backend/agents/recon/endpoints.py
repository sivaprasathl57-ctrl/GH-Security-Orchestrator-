"""
Module 1 — Endpoint Discovery & Attack Surface Agent (Inch-by-Inch)

Multi-layered crawl & endpoint profiling:
  1. Deep homepage crawling for <a> links, <form> targets with inputs, <script src> files.
  2. Robots.txt and sitemap.xml parsing for disclosed paths, user-agents, and disallowed directories.
  3. RFC 9116 Security.txt discovery & parsing (Contacts, Policies, Encryption).
  4. Expanded high-risk & sensitive security endpoints probe (~40 paths):
     - Sensitive disclosures (.env, .git/HEAD, .git/config, config.json, web.config, phpinfo.php)
     - API & documentation interfaces (/api, /api/v1, /api/v2, /graphql, /swagger.json, /openapi.json)
     - Framework & actuator metrics (/actuator/health, /actuator/env, /server-status, /metrics)
     - Administrative & authentication portals (/admin, /login, /wp-admin, /wp-login.php)
"""
import re
import urllib.request
import urllib.error
from urllib.parse import urlparse, urljoin

try:
    from bs4 import BeautifulSoup
    _HAS_BS4 = True
except ImportError:
    _HAS_BS4 = False

WELL_KNOWN_PATHS = [
    # APIs & Specs
    "/api", "/api/v1", "/api/v2", "/api/v3", "/graphql", "/graphiql",
    "/swagger.json", "/swagger/v1/swagger.json", "/swagger-ui.html", "/openapi.json",
    "/docs", "/redoc", "/api-docs",
    # Sensitive Configs & Source Code Exposures
    "/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config",
    "/config.json", "/web.config", "/phpinfo.php", "/.DS_Store",
    # Framework Actuators & Metrics
    "/actuator/health", "/actuator/env", "/actuator/metrics", "/actuator/beans",
    "/server-status", "/metrics", "/health", "/healthz", "/status",
    # Administrative & Auth Portals
    "/admin", "/administrator", "/login", "/wp-admin", "/wp-login.php",
    "/cpanel", "/webmail", "/.well-known/openid-configuration",
    # Security Policies
    "/.well-known/security.txt", "/security.txt",
]


def _fetch(url: str, timeout: float = 5.0) -> tuple:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Module1-Recon/1.0"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read(300_000)


def _crawl_homepage(base_url: str) -> dict:
    links, forms, scripts = set(), [], set()
    try:
        status, body = _fetch(base_url)
        text = body.decode(errors="ignore")
    except (urllib.error.URLError, TimeoutError, OSError):
        return {"links": [], "forms": [], "scripts": []}

    if _HAS_BS4:
        soup = BeautifulSoup(text, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href and not href.startswith("javascript:") and not href.startswith("mailto:") and not href.startswith("tel:"):
                links.add(urljoin(base_url, href))
        for s in soup.find_all("script", src=True):
            scripts.add(urljoin(base_url, s["src"]))
        for f in soup.find_all("form"):
            forms.append({
                "action": urljoin(base_url, f.get("action", "")),
                "method": (f.get("method") or "GET").upper(),
                "inputs": [i.get("name") for i in f.find_all(["input", "textarea", "select"]) if i.get("name")],
            })
    else:
        for href in re.findall(r'href=["\']([^"\']+)["\']', text):
            if href and not href.startswith("javascript:") and not href.startswith("mailto:"):
                links.add(urljoin(base_url, href))
        for src in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', text):
            scripts.add(urljoin(base_url, src))

    same_host = urlparse(base_url).hostname
    links = [l for l in links if urlparse(l).hostname in (same_host, None)]
    return {"links": sorted(links)[:250], "forms": forms, "scripts": sorted(scripts)[:120]}


def _parse_robots_sitemap(base_url: str) -> list:
    disclosed = []
    try:
        _, body = _fetch(urljoin(base_url, "/robots.txt"), timeout=4.0)
        text = body.decode(errors="ignore")
        for line in text.splitlines():
            m = re.match(r'(?i)(disallow|allow|sitemap)\s*:\s*(\S+)', line.strip())
            if m:
                disclosed.append({"source": "robots.txt", "directive": m.group(1).capitalize(), "path": m.group(2)})
    except Exception:
        pass

    try:
        _, body = _fetch(urljoin(base_url, "/sitemap.xml"), timeout=4.0)
        text = body.decode(errors="ignore")
        for loc in re.findall(r'<loc>([^<]+)</loc>', text)[:50]:
            disclosed.append({"source": "sitemap.xml", "directive": "URL", "path": loc})
    except Exception:
        pass

    return disclosed


def _parse_security_txt(base_url: str) -> dict:
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            status, body = _fetch(urljoin(base_url, path), timeout=3.5)
            if status == 200:
                text = body.decode(errors="ignore")
                parsed = {"found": True, "path": path, "raw": text[:500]}
                for line in text.splitlines():
                    if ":" in line and not line.strip().startswith("#"):
                        k, v = line.split(":", 1)
                        parsed[k.strip().lower()] = v.strip()
                return parsed
        except Exception:
            continue
    return {"found": False}


def _check_well_known(base_url: str) -> list:
    found = []
    for path in WELL_KNOWN_PATHS:
        try:
            status, body = _fetch(urljoin(base_url, path), timeout=3.0)
            if status < 400:
                category = "General"
                if any(x in path for x in (".env", ".git", "config", "phpinfo")):
                    category = "Sensitive File Disclosure"
                elif any(x in path for x in ("api", "graphql", "swagger", "openapi", "docs")):
                    category = "API / Documentation"
                elif any(x in path for x in ("admin", "login", "cpanel", "webmail")):
                    category = "Auth / Admin Interface"
                elif any(x in path for x in ("actuator", "metrics", "health", "status")):
                    category = "Monitoring / Health Check"
                elif "security.txt" in path:
                    category = "Security Disclosure Policy"

                found.append({
                    "path": path,
                    "status": status,
                    "category": category,
                    "size_bytes": len(body),
                })
        except Exception:
            continue
    return found


def discover(url: str) -> dict:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    base_url = f"{parsed.scheme or 'https'}://{parsed.hostname}"
    crawl = _crawl_homepage(base_url)
    disclosed = _parse_robots_sitemap(base_url)
    well_known = _check_well_known(base_url)
    security_txt = _parse_security_txt(base_url)

    all_paths = set(crawl["links"]) | {d["path"] for d in disclosed} | {w["path"] for w in well_known}

    # Identify potential sensitive risk paths found
    sensitive_findings = [w for w in well_known if w["category"] == "Sensitive File Disclosure"]

    return {
        "base_url": base_url,
        "crawled_links": crawl["links"],
        "forms_found": crawl["forms"],
        "scripts_found": crawl["scripts"],
        "disclosed_via_robots_sitemap": disclosed,
        "well_known_paths_present": well_known,
        "security_txt": security_txt,
        "sensitive_exposures": sensitive_findings,
        "total_endpoints": len(all_paths),
    }
