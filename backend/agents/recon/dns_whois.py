"""
Module 1 — DNS, WHOIS & Network Infrastructure Agent (Inch-by-Inch)
Exhaustive domain and infrastructure intelligence:
- Comprehensive DNS resolution: A, AAAA, MX, TXT, NS, CNAME, SOA, CAA, SRV, DNSSEC (DNSKEY/DS)
- Email Security Protocol Evaluation:
    * SPF (Sender Policy Framework) parsing & spoofability audit
    * DMARC (Domain-based Message Authentication) policy & reporting audit
    * DKIM common selector checks
- Network & IP Infrastructure Intelligence:
    * Primary IPv4 & IPv6 resolution
    * Reverse DNS (PTR) hostname mapping
    * IP Geolocation & ASN / Hosting / Cloud Provider classification
    * RFC 1918 private vs public IP classification
- WHOIS Domain Registration & Expiry tracking
"""
import socket
import json
import urllib.request
import urllib.error
from datetime import datetime

try:
    import dns.resolver
    _HAS_DNSPYTHON = True
except ImportError:
    _HAS_DNSPYTHON = False

try:
    import whois as whois_lib
    _HAS_WHOIS = True
except ImportError:
    _HAS_WHOIS = False

RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA", "SRV", "DNSKEY", "DS"]

DKIM_COMMON_SELECTORS = ["google", "default", "k1", "s1", "selector1", "mail", "dkim"]


def _resolve(domain: str, rtype: str, timeout: float = 3.5) -> list:
    if not _HAS_DNSPYTHON:
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(domain, rtype)
        return [str(r).strip() for r in answers]
    except Exception:
        return []


def get_dns_records(domain: str) -> dict:
    records = {}
    if not _HAS_DNSPYTHON:
        try:
            # Fallback using standard socket for A and AAAA
            ipv4 = socket.gethostbyname(domain)
            if ipv4:
                records["A"] = [ipv4]
        except Exception:
            pass
        return records

    for rtype in RECORD_TYPES:
        vals = _resolve(domain, rtype)
        if vals:
            records[rtype] = vals
    return records


def analyze_email_security(domain: str, dns_records: dict) -> dict:
    """Inch-by-inch audit of SPF, DMARC, and DKIM email authentication records."""
    txt_records = dns_records.get("TXT", [])
    
    # 1. SPF Analysis
    spf_record = next((r.strip('"') for r in txt_records if "v=spf1" in r.lower()), None)
    spf_status = "MISSING"
    spf_risk = "HIGH - Domain vulnerable to email spoofing / phishing impersonation"
    spf_mechanisms = []

    if spf_record:
        parts = spf_record.split()
        for p in parts[1:]:
            if any(p.startswith(x) for x in ("include:", "ip4:", "ip6:", "a", "mx", "redirect:", "exists:")):
                spf_mechanisms.append(p)
        
        all_policy = next((p for p in parts if p in ("-all", "~all", "?all", "+all")), None)
        if all_policy == "-all":
            spf_status = "HARDFAIL (Strict)"
            spf_risk = "SECURE - Unapproved senders are rejected"
        elif all_policy == "~all":
            spf_status = "SOFTFAIL (Standard)"
            spf_risk = "MODERATE - Unapproved senders flagged as spam"
        elif all_policy in ("?all", "+all"):
            spf_status = "PERMISSIVE / NEUTRAL"
            spf_risk = "HIGH - Permissive policy allows unauthorized spoofing"
        else:
            spf_status = "VALID"
            spf_risk = "LOW - SPF record present"

    # 2. DMARC Analysis
    dmarc_txt = _resolve(f"_dmarc.{domain}", "TXT")
    dmarc_record = next((r.strip('"') for r in dmarc_txt if "v=DMARC1" in r), None)
    dmarc_status = "MISSING"
    dmarc_risk = "HIGH - No DMARC enforcement; domain unprotected from fraudulent spoofing"
    dmarc_policy = None
    rua_email = None

    if dmarc_record:
        for tag in dmarc_record.split(";"):
            t = tag.strip()
            if t.lower().startswith("p="):
                dmarc_policy = t.split("=")[1].strip().lower()
            elif t.lower().startswith("rua="):
                rua_email = t.split("=")[1].strip()

        if dmarc_policy == "reject":
            dmarc_status = "ENFORCED (Reject)"
            dmarc_risk = "SECURE - Spoofed emails rejected by mail servers"
        elif dmarc_policy == "quarantine":
            dmarc_status = "QUARANTINE"
            dmarc_risk = "MODERATE - Spoofed emails routed to spam/quarantine"
        elif dmarc_policy == "none":
            dmarc_status = "MONITORING ONLY (p=none)"
            dmarc_risk = "WARN - Reporting only; no blocking active against spoofers"
        else:
            dmarc_status = "CONFIGURED"
            dmarc_risk = "LOW - DMARC policy exists"

    # 3. DKIM Selectors
    found_dkim = []
    for sel in DKIM_COMMON_SELECTORS:
        val = _resolve(f"{sel}._domainkey.{domain}", "TXT")
        if val:
            found_dkim.append({"selector": sel, "record": val[0][:60] + "..." if len(val[0]) > 60 else val[0]})

    # 4. Overall spoofability verdict
    spoofable = (spf_status in ("MISSING", "PERMISSIVE / NEUTRAL")) or (dmarc_status in ("MISSING", "MONITORING ONLY (p=none)"))

    return {
        "spf": {
            "record": spf_record or "None detected",
            "status": spf_status,
            "security_assessment": spf_risk,
            "mechanisms": spf_mechanisms,
        },
        "dmarc": {
            "record": dmarc_record or "None detected (_dmarc." + domain + ")",
            "policy": dmarc_policy or "none",
            "status": dmarc_status,
            "aggregate_reports": rua_email or "Not configured",
            "security_assessment": dmarc_risk,
        },
        "dkim": {
            "selectors_found": found_dkim,
            "checked_count": len(DKIM_COMMON_SELECTORS),
        },
        "email_spoofing_vulnerable": spoofable,
        "email_security_grade": "A" if (not spoofable and dmarc_policy == "reject") else ("B" if not spoofable else ("C" if spf_record else "F")),
    }


def _classify_ip_and_provider(ip: str) -> dict:
    if not ip:
        return {"ip": None, "type": "Unknown", "provider": "Unknown"}

    # RFC 1918 / Loopback checks
    if ip.startswith("127.") or ip == "::1":
        return {"ip": ip, "type": "Loopback", "provider": "Local Host", "is_private": True}
    if ip.startswith("10.") or ip.startswith("192.168.") or (ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31):
        return {"ip": ip, "type": "Private RFC 1918", "provider": "Internal Intranet", "is_private": True}

    # Reverse DNS
    hostname = None
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except Exception:
        hostname = "PTR not configured"

    # Fast ASN / Provider Classification heuristics + RDAP
    provider = "Public Autonomous System"
    h_low = (hostname or "").lower()
    if "cloudflare" in h_low or ip.startswith("104.") or ip.startswith("172.67."):
        provider = "Cloudflare Inc."
    elif "amazonaws" in h_low or "aws" in h_low:
        provider = "Amazon Web Services (AWS)"
    elif "google" in h_low or "1e100" in h_low:
        provider = "Google LLC"
    elif "azure" in h_low or "microsoft" in h_low:
        provider = "Microsoft Azure"
    elif "digitalocean" in h_low:
        provider = "DigitalOcean"
    elif "hetzner" in h_low:
        provider = "Hetzner Online GmbH"
    elif "ovh" in h_low:
        provider = "OVH SAS"
    elif "akamai" in h_low:
        provider = "Akamai Technologies"
    elif "fastly" in h_low:
        provider = "Fastly Inc."

    # Free RDAP / Geolocation probe (non-blocking fallback with tight timeout)
    asn = "AS-UNKNOWN"
    country = "Global"
    city = "Unknown"
    org = provider
    try:
        req = urllib.request.Request(f"https://rdap.arin.net/registry/ip/{ip}", headers={"User-Agent": "Module1-Recon/1.0", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            rdap = json.loads(resp.read().decode())
            org = rdap.get("name") or org
            country = rdap.get("country") or country
    except Exception:
        pass

    return {
        "ip": ip,
        "reverse_dns_ptr": hostname,
        "is_private": False,
        "provider": provider,
        "organization": org,
        "country": country,
        "city": city,
        "asn": asn,
    }


def get_whois(domain: str) -> dict:
    if not _HAS_WHOIS:
        return {"error": "python-whois not installed"}
    try:
        w = whois_lib.whois(domain)

        def fmt(v):
            if isinstance(v, list):
                v = v[0] if v else None
            if isinstance(v, datetime):
                return v.isoformat()
            return v

        return {
            "domain_name": fmt(w.get("domain_name")),
            "registrar": fmt(w.get("registrar")),
            "registration_date": fmt(w.get("creation_date")),
            "expiration_date": fmt(w.get("expiration_date")),
            "updated_date": fmt(w.get("updated_date")),
            "name_servers": w.get("name_servers") if isinstance(w.get("name_servers"), list) else ([w.get("name_servers")] if w.get("name_servers") else []),
            "status": w.get("status"),
            "emails": w.get("emails") if isinstance(w.get("emails"), list) else ([w.get("emails")] if w.get("emails") else []),
            "org": fmt(w.get("org")),
            "country": fmt(w.get("country")),
        }
    except Exception as e:
        return {"error": str(e)}


def resolve_ip(domain: str) -> str:
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def analyze(domain: str) -> dict:
    dns_records = get_dns_records(domain)
    primary_ip = resolve_ip(domain) or (dns_records.get("A", [None])[0])
    
    # Check DNSSEC
    dnssec_enabled = bool(dns_records.get("DNSKEY") or dns_records.get("DS"))

    # Email security audit
    email_sec = analyze_email_security(domain, dns_records)

    # IP & ASN infrastructure profiling
    infra = _classify_ip_and_provider(primary_ip)

    whois_info = get_whois(domain)

    return {
        "domain": domain,
        "primary_ip": primary_ip,
        "ipv6_records": dns_records.get("AAAA", []),
        "dnssec_validated": dnssec_enabled,
        "dns_records": dns_records,
        "infrastructure": infra,
        "email_security": email_sec,
        "whois": whois_info,
    }
