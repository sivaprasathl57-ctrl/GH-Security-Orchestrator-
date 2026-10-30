"""
Module 1 — Subdomain Enumeration & Surface Mapping Agent (Inch-by-Inch)

Dual-engine enumeration + Active live-host probing:
  1. Certificate Transparency (crt.sh) queries for public TLS certificate issuance logs.
  2. Expanded high-frequency enterprise & offensive subdomains wordlist (~100 targets).
  3. Active live-host HTTP/HTTPS probe:
     - IP resolution
     - HTTP response status code (200 OK, 401 Unauthorized, 403 Forbidden, 301/302 Redirect)
     - Server banner extraction
     - HTML Page title discovery
     - Alive vs Unreachable classification
"""
import json
import re
import socket
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor

COMMON_SUBDOMAINS = [
    # Core web & routing
    "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2",
    "dns", "dns1", "gateway", "router", "cdn", "static", "assets", "media", "img",
    # Administrative & Access portals
    "admin", "administrator", "portal", "login", "auth", "sso", "idp", "okta",
    "access", "cpanel", "whm", "webdisk", "direct", "vpn", "remote", "bastion",
    # Development, QA & Staging
    "dev", "development", "staging", "stage", "test", "testing", "qa", "uat",
    "sandbox", "demo", "preview", "beta", "alpha", "lab", "poc",
    # CI/CD, Repositories & Build
    "git", "gitlab", "github", "jenkins", "ci", "cd", "teamcity", "bamboo",
    "build", "nexus", "artifactory", "repo", "registry", "docker", "k8s",
    # APIs & Microservices
    "api", "api-dev", "api-staging", "v1", "v2", "v3", "graphql", "rest", "grpc",
    "backend", "server", "app", "mobile", "ws", "socket", "connect", "service",
    # Monitoring, Logging & Data
    "status", "health", "metrics", "monitor", "grafana", "prometheus", "kibana",
    "elastic", "elasticsearch", "splunk", "zabbix", "sentry", "log", "logs",
    "db", "database", "sql", "mysql", "postgres", "redis", "memcached",
    # Corporate, Support & Commerce
    "docs", "documentation", "wiki", "confluence", "jira", "help", "support",
    "faq", "blog", "news", "shop", "store", "pay", "payment", "billing", "cart",
    "dashboard", "panel", "client", "members", "partner", "partners", "corp", "internal",
]


def from_certificate_transparency(domain: str, timeout: int = 8) -> list:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Module1-Recon/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
        names = set()
        for entry in data:
            for n in entry.get("name_value", "").split("\n"):
                n = n.strip().lstrip("*.")
                if n and n.endswith(domain) and " " not in n:
                    names.add(n)
        return sorted(names)
    except Exception:
        return []


def _probe_single_subdomain(fqdn: str) -> dict:
    ip = None
    try:
        ip = socket.gethostbyname(fqdn)
    except socket.gaierror:
        return None

    http_status = None
    server = None
    title = None
    alive = False

    # Attempt fast HTTP probe on port 80 / 443
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(
                f"{scheme}://{fqdn}",
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Module1-Recon/1.0"}
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                http_status = resp.status
                server = resp.headers.get("Server") or "Disclosed"
                body_sample = resp.read(16_000).decode(errors="ignore")
                m = re.search(r'<title[^>]*>([^<]+)</title>', body_sample, re.I)
                if m:
                    title = m.group(1).strip()
                alive = True
                break
        except urllib.error.HTTPError as e:
            http_status = e.code
            server = e.headers.get("Server") if hasattr(e, "headers") else None
            alive = True
            break
        except Exception:
            continue

    return {
        "subdomain": fqdn,
        "ip": ip,
        "alive": alive,
        "http_status": http_status or ("Resolved (No HTTP)" if ip else "Dead"),
        "server": server or "—",
        "title": title or "—",
    }


def from_common_names(domain: str, max_workers: int = 20) -> list:
    subdomain_candidates = [f"{sub}.{domain}" for sub in COMMON_SUBDOMAINS]
    found = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(_probe_single_subdomain, subdomain_candidates)
        for res in results:
            if res:
                found.append(res)
    return found


def enumerate(domain: str) -> dict:
    ct_names = from_certificate_transparency(domain)
    probed_results = from_common_names(domain)

    # Convert probed results for backward compatibility
    resolved_with_ip = [{"subdomain": r["subdomain"], "ip": r["ip"]} for r in probed_results]
    
    # Merge all unique subdomain names
    all_names = sorted(set(ct_names) | {r["subdomain"] for r in probed_results})

    # Build inch-by-inch detailed status list
    subdomains_deep = []
    seen_fqdn = set()
    for r in probed_results:
        seen_fqdn.add(r["subdomain"])
        subdomains_deep.append(r)

    # For CT names not probed via common list, probe top 15
    unprobed_ct = [n for n in ct_names if n not in seen_fqdn][:15]
    if unprobed_ct:
        with ThreadPoolExecutor(max_workers=10) as executor:
            ct_probes = list(executor.map(_probe_single_subdomain, unprobed_ct))
            for name, res in zip(unprobed_ct, ct_probes):
                if res:
                    subdomains_deep.append(res)
                else:
                    subdomains_deep.append({
                        "subdomain": name,
                        "ip": "Unresolved (CT Log)",
                        "alive": False,
                        "http_status": "DNS Lookup Failed",
                        "server": "—",
                        "title": "—",
                    })

    alive_count = sum(1 for s in subdomains_deep if s.get("alive"))

    return {
        "total_found": len(all_names),
        "total_alive": alive_count,
        "subdomains": all_names,
        "resolved_with_ip": resolved_with_ip,
        "subdomains_deep": subdomains_deep,
        "source": "crt.sh (Certificate Transparency logs) + High-Frequency Enterprise DNS Wordlist (~100 targets)",
    }
