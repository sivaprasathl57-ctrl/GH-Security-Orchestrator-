"""
Module 1 — OSINT & Intelligence Gathering Agent (Inch-by-Inch)

Gathers company and employee-adjacent intelligence using ToS-safe, ethical techniques:
  - GitHub Organization API: Public repos, location, blog, public members.
  - Comprehensive Penetration-Testing Search Dorks:
      * Cloud storage leaks (AWS S3, Azure Blobs)
      * Exposed database dumps & backups (.sql, .dump, .bak)
      * Leaked credentials & tokens on GitHub & Pastebin
      * Admin, login & portal exposures (inurl:admin, inurl:login)
      * Subdomain wildcard discovery
      * Document metadata leakage (.pdf, .docx, .xlsx, .csv)
  - Corporate Email Address Convention Analysis (7 standard enterprise patterns).
  - Data Breach Exposure guidance (Have I Been Pwned integration / manual query).
"""
import json
import os
import urllib.request
import urllib.error
import urllib.parse

GITHUB_API = "https://api.github.com"


def github_org_lookup(org_or_domain: str, timeout: int = 8) -> dict:
    guess = org_or_domain.split(".")[0]
    try:
        req = urllib.request.Request(
            f"{GITHUB_API}/orgs/{guess}",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "Module1-Recon/1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
        org_info = {
            "login": data.get("login"),
            "name": data.get("name"),
            "blog": data.get("blog"),
            "public_repos": data.get("public_repos"),
            "location": data.get("location"),
            "email": data.get("email"),
            "html_url": data.get("html_url"),
            "description": data.get("description"),
        }
    except Exception:
        return {"found": False, "note": f"No public GitHub organization found for slug '{guess}'."}

    members = []
    try:
        req = urllib.request.Request(
            f"{GITHUB_API}/orgs/{guess}/members",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "Module1-Recon/1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
        members = [{"username": m.get("login"), "profile": m.get("html_url")} for m in data[:30]]
    except Exception:
        pass

    return {"found": True, "org": org_info, "public_members": members}


def search_dorks(company_name: str, domain: str) -> dict:
    q = urllib.parse.quote

    def google(query):
        return f"https://www.google.com/search?q={q(query)}"

    def bing(query):
        return f"https://www.bing.com/search?q={q(query)}"

    return {
        "subdomain_wildcard_discovery": google(f"site:*.{domain} -www.{domain}"),
        "exposed_admin_and_logins": google(f"site:{domain} inurl:admin OR inurl:login OR inurl:portal OR inurl:signin"),
        "exposed_config_and_env": google(f"site:{domain} (ext:env OR ext:log OR ext:ini OR ext:conf OR ext:yaml)"),
        "exposed_database_backups": google(f"site:{domain} (ext:sql OR ext:dump OR ext:bak OR ext:bkp OR ext:tar.gz)"),
        "public_documents_with_metadata": google(f"site:{domain} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)"),
        "cloud_storage_bucket_exposure": google(f'site:s3.amazonaws.com OR site:blob.core.windows.net "{domain}"'),
        "leaked_passwords_and_tokens": google(f'site:github.com "{domain}" password OR token OR secret OR api_key'),
        "pastebin_credential_leaks": google(f'site:pastebin.com "{domain}"'),
        "employees_on_linkedin": google(f'site:linkedin.com/in "{company_name or domain}"'),
        "employees_on_linkedin_bing": bing(f'site:linkedin.com/in "{company_name or domain}"'),
        "company_linkedin_profile": google(f'site:linkedin.com/company "{company_name or domain}"'),
        "job_postings_tech_stack": google(f'site:{domain} (careers OR jobs OR "requirements" OR "tech stack")'),
        "social_media_handles": google(f'site:twitter.com OR site:x.com OR site:facebook.com "{company_name or domain}"'),
    }


def guess_email_patterns(domain: str, sample_name: str = "First Last") -> list:
    first, *rest = sample_name.strip().split(" ")
    last = rest[-1] if rest else ""
    first, last = first.lower(), last.lower()
    if not last:
        return []
    
    patterns = [
        {"pattern": f"{first}.{last}@{domain}", "format": "firstname.lastname", "commonality": "Most common (Enterprise)"},
        {"pattern": f"{first[0]}{last}@{domain}", "format": "f.lastname", "commonality": "Common (Tech / Finance)"},
        {"pattern": f"{first}@{domain}", "format": "firstname", "commonality": "Common (Startups / Small teams)"},
        {"pattern": f"{first}{last}@{domain}", "format": "firstnamelastname", "commonality": "Moderate"},
        {"pattern": f"{first}_{last}@{domain}", "format": "firstname_lastname", "commonality": "Moderate"},
        {"pattern": f"{last}.{first}@{domain}", "format": "lastname.firstname", "commonality": "Academic / Gov"},
        {"pattern": f"{first}{last[0]}@{domain}", "format": "firstnamel", "commonality": "Alternative"},
    ]
    return patterns


def check_breaches(domain: str, timeout: int = 8) -> dict:
    api_key = os.environ.get("HIBP_API_KEY")
    if not api_key:
        return {
            "checked": False,
            "note": "Set HIBP_API_KEY environment variable to enable automated Have I Been Pwned domain breach verification.",
            "manual_check_url": f"https://haveibeenpwned.com/DomainSearch",
        }
    try:
        req = urllib.request.Request(
            f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}",
            headers={"hibp-api-key": api_key, "User-Agent": "Module1-Recon/1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"checked": True, "breaches": json.loads(resp.read())}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"checked": True, "breaches": [], "note": "No public domain breaches recorded in Have I Been Pwned database."}
        return {"checked": False, "error": str(e)}
    except Exception as e:
        return {"checked": False, "error": str(e)}


def gather(company_name: str, domain: str) -> dict:
    return {
        "github": github_org_lookup(domain),
        "search_dorks": search_dorks(company_name, domain),
        "email_pattern_examples": guess_email_patterns(domain),
        "breach_check": check_breaches(domain),
    }
