"""
Test Suite: Module 1 — Inch-by-Inch Reconnaissance Deep Intelligence Verification
Verifies all 7 agents, email security, security headers scorecard, subdomain live host probing,
cryptographic TLS analysis, and executive summary risk calculation.
"""
import pytest
import asyncio
from unittest.mock import patch, MagicMock

from backend.agents.recon import dns_whois, subdomains, network_scan, web_recon, endpoints, osint, module1_orchestrator


def test_dns_whois_deep_intelligence():
    """Verify DNS, Email Security (SPF/DMARC/DKIM), and Infrastructure intelligence."""
    # Test analyze_email_security with permissive SPF and missing DMARC
    mock_records = {
        "A": ["93.184.216.34"],
        "TXT": ['"v=spf1 include:_spf.example.com ?all"'],
    }
    with patch.object(dns_whois, "_resolve", return_value=[]):
        email_sec = dns_whois.analyze_email_security("example.com", mock_records)
        assert "spf" in email_sec
        assert email_sec["spf"]["status"] == "PERMISSIVE / NEUTRAL"
        assert email_sec["email_spoofing_vulnerable"] is True
        assert "dmarc" in email_sec
        assert email_sec["dmarc"]["status"] == "MISSING"

    # Test analyze_email_security with strict SPF and enforced DMARC
    with patch.object(dns_whois, "_resolve", return_value=['v=DMARC1; p=reject; rua=mailto:dmarc@example.com']):
        strict_records = {
            "A": ["93.184.216.34"],
            "TXT": ['"v=spf1 ip4:93.184.216.34 -all"'],
        }
        strict_email_sec = dns_whois.analyze_email_security("example.com", strict_records)
        assert strict_email_sec["spf"]["status"] == "HARDFAIL (Strict)"
        assert strict_email_sec["dmarc"]["status"] == "ENFORCED (Reject)"
        assert strict_email_sec["email_spoofing_vulnerable"] is False
        assert strict_email_sec["email_security_grade"] == "A"

    # Test infrastructure classification
    infra = dns_whois._classify_ip_and_provider("127.0.0.1")
    assert infra["is_private"] is True
    assert infra["type"] == "Loopback"

    public_infra = dns_whois._classify_ip_and_provider("104.21.5.12")
    assert public_infra["is_private"] is False
    assert "Cloudflare" in public_infra["provider"]


def test_subdomains_deep_surface_mapping():
    """Verify subdomain enumeration with active probing and deep fields."""
    with patch.object(subdomains, "from_certificate_transparency", return_value=["api.example.com", "dev.example.com"]):
        with patch.object(subdomains, "from_common_names", return_value=[
            {"subdomain": "www.example.com", "ip": "93.184.216.34", "alive": True, "http_status": 200, "server": "nginx", "title": "Example Domain"},
            {"subdomain": "mail.example.com", "ip": "93.184.216.35", "alive": False, "http_status": "Dead", "server": "—", "title": "—"}
        ]):
            res = subdomains.enumerate("example.com")
            assert res["total_found"] >= 3
            assert "subdomains_deep" in res
            assert "resolved_with_ip" in res
            # Verify structure of subdomains_deep
            assert any(s["subdomain"] == "www.example.com" and s["alive"] is True for s in res["subdomains_deep"])


def test_network_scan_risk_classification():
    """Verify port scan risk classification and service identification."""
    with patch.object(network_scan, "_probe_port") as mock_probe:
        mock_probe.side_effect = lambda host, port: {
            "port": port, "protocol": "tcp", "state": "open", "service": "MySQL",
            "risk": "HIGH", "risk_description": "MySQL database server directly exposed",
            "banner": "8.0.32 MySQL Community Server", "version_guess": "MySQL 8.0.32"
        } if port == 3306 else None

        res = network_scan._pure_python_scan("127.0.0.1", aggressive=False)
        assert res["engine"] == "python-socket-multithreaded"
        assert len(res["open_ports"]) == 1
        assert res["open_ports"][0]["port"] == 3306
        assert res["open_ports"][0]["risk"] == "HIGH"
        assert res["high_risk_ports_exposed"] == 1


def test_web_recon_deep_security_headers_and_cookies():
    """Verify security headers compliance audit, cookie security, and HTTP methods."""
    # Test security headers scoring
    headers_insecure = {
        "Server": "Apache/2.4.49",
        "X-Powered-By": "PHP/7.4.3",
    }
    audit_insecure = web_recon._audit_security_headers(headers_insecure)
    assert audit_insecure["score"] < 50
    assert audit_insecure["grade"] in ("D", "F")
    assert audit_insecure["failed"] >= 3
    assert len(audit_insecure["information_leaks"]) >= 2

    headers_secure = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=()",
    }
    audit_secure = web_recon._audit_security_headers(headers_secure)
    assert audit_secure["score"] >= 85
    assert audit_secure["grade"] == "A"
    assert audit_secure["passed"] == 6

    # Test cookie parsing and security flags
    class MockHeaders:
        def get_all(self, name):
            if name == "Set-Cookie":
                return [
                    "sessionid=xyz123; Path=/; HttpOnly; Secure; SameSite=Strict",
                    "tracking_id=abc456; Path=/; Domain=.example.com",
                ]
            return []

    cookies = web_recon._parse_cookies(MockHeaders())
    assert len(cookies) == 2
    session_cookie = next(c for c in cookies if c["name"] == "sessionid")
    assert session_cookie["type"] == "Session ID"
    assert session_cookie["http_only"] is True
    assert session_cookie["secure"] is True
    assert session_cookie["same_site"] == "Strict"

    tracking_cookie = next(c for c in cookies if c["name"] == "tracking_id")
    assert tracking_cookie["http_only"] is False
    assert any("Missing HttpOnly" in f for f in tracking_cookie["security_flags"])


def test_endpoints_sensitive_paths_and_security_txt():
    """Verify security.txt discovery and sensitive configuration exposure mapping."""
    with patch.object(endpoints, "_fetch") as mock_fetch:
        def mock_fetch_fn(url, timeout=3.0):
            if ".env" in url:
                return 200, b"DB_PASSWORD=supersecret\nAPI_KEY=xyz"
            if "security.txt" in url:
                return 200, b"Contact: security@example.com\nPolicy: https://example.com/security"
            return 404, b"Not Found"

        mock_fetch.side_effect = mock_fetch_fn

        found = endpoints._check_well_known("https://example.com")
        env_hit = next((f for f in found if f["path"] == "/.env"), None)
        assert env_hit is not None
        assert env_hit["category"] == "Sensitive File Disclosure"

        sec_txt = endpoints._parse_security_txt("https://example.com")
        assert sec_txt["found"] is True
        assert sec_txt["contact"] == "security@example.com"


def test_osint_penetration_testing_dorks():
    """Verify 13 offensive OSINT dorks and corporate email convention patterns."""
    intel = osint.gather("Example Corp", "example.com")
    assert "search_dorks" in intel
    dorks = intel["search_dorks"]
    assert "subdomain_wildcard_discovery" in dorks
    assert "exposed_admin_and_logins" in dorks
    assert "cloud_storage_bucket_exposure" in dorks
    assert "leaked_passwords_and_tokens" in dorks

    email_patterns = intel["email_pattern_examples"]
    assert len(email_patterns) >= 5
    first_last = next(p for p in email_patterns if p["format"] == "firstname.lastname")
    assert first_last["pattern"] == "first.last@example.com"


@pytest.mark.asyncio
async def test_module1_orchestrator_inch_by_inch_pipeline():
    """Verify full Module 1 orchestrator pipeline emits enriched events and computes dynamic risk score."""
    job = {
        "id": "job_test_recon",
        "status": "pending",
        "events": [],
        "report": {},
    }

    # Mock all 7 agents
    with patch.object(dns_whois, "analyze", return_value={
        "domain": "example.com",
        "primary_ip": "93.184.216.34",
        "dns_records": {"A": ["93.184.216.34"], "MX": ["mail.example.com"]},
        "infrastructure": {"ip": "93.184.216.34", "provider": "EDGECAST", "reverse_dns_ptr": "example.com"},
        "email_security": {"spf": {"status": "HARDFAIL (Strict)"}, "dmarc": {"status": "ENFORCED (Reject)"}, "email_spoofing_vulnerable": False, "email_security_grade": "A"},
        "whois": {"registrar": "ICANN"},
    }):
        with patch.object(subdomains, "enumerate", return_value={
            "total_found": 5, "total_alive": 3, "subdomains": ["www.example.com", "api.example.com"],
            "subdomains_deep": [{"subdomain": "www.example.com", "ip": "93.184.216.34", "alive": True, "http_status": 200}]
        }):
            with patch.object(network_scan, "scan", return_value={
                "engine": "python-socket", "os_guess": "Linux 5.x",
                "open_ports": [{"port": 443, "service": "HTTPS", "risk": "INFO"}],
                "high_risk_ports_exposed": 0, "ports_scanned": 32
            }):
                with patch.object(web_recon, "analyze", return_value={
                    "status_code": 200, "server_banner": "nginx/1.22",
                    "technologies": ["React", "Nginx"], "waf_detected": ["Cloudflare"],
                    "cookies": [{"name": "sess", "type": "Session ID", "http_only": True, "secure": True}],
                    "security_headers_audit": {"grade": "A", "score": 90, "passed": 5, "failed": 1, "warnings": 0},
                    "http_methods": {"allowed_methods": ["GET", "POST", "OPTIONS"], "dangerous_methods": []}
                }):
                    with patch.object(endpoints, "discover", return_value={
                        "total_endpoints": 25, "crawled_links": ["https://example.com/about"],
                        "sensitive_exposures": [], "security_txt": {"found": True, "contact": "sec@example.com"}
                    }):
                        with patch.object(osint, "gather", return_value={
                            "github": {"found": True}, "search_dorks": {"subdomains": "https://google.com"},
                            "email_pattern_examples": []
                        }):
                            with patch.object(module1_orchestrator.cve_lookup, "analyze", return_value={
                                "software_checked": 2, "total_cves_found": 0, "findings": [], "severity_counts": {}
                            }):
                                events = []
                                async for ev in module1_orchestrator.run_recon(job, "example.com", aggressive=False, run_osint=True):
                                    events.append(ev)

                                assert job["status"] == "completed"
                                rep = job["report"]
                                assert "executive_summary" in rep
                                summary = rep["executive_summary"]
                                assert summary["risk_score"] >= 80
                                assert summary["risk_rating"] == "Good"
                                assert summary["security_headers_grade"] == "A"
                                assert summary["email_security_grade"] == "A"
                                assert summary["waf_detected"] is True
                                assert summary["subdomains_found"] == 5
                                assert summary["subdomains_alive"] == 3
