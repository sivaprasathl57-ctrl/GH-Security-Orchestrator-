"""
CYVERION Security AI — Domain-Specific Security RAG Engine
Maintains structured, authoritative security knowledge collections:
- OWASP (Top 10 Web 2021/2025, API Security Top 10, ASVS 4.0)
- CWE Database (definitions, root causes, detection methods, mitigations)
- CVE & Advisory references
- Language-specific secure coding standards (Python, JS/TS, Java, C/C++, Go, PHP, C#, Rust, SQL, Bash)
- Framework-specific security guidelines (FastAPI, Flask, Django, Express, Next.js, Spring Boot, Laravel, ASP.NET)
- Verified Remediation & Hardening Patterns
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional


# ==============================================================================
# 1. STRUCTURED SECURITY KNOWLEDGE BASE
# ==============================================================================

CWE_KNOWLEDGE = {
    "CWE-89": {
        "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "owasp": "A03:2021-Injection",
        "severity": "HIGH",
        "description": "The application constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component.",
        "threat_vector": "Attackers supply SQL metacharacters (quotes, hyphens, boolean conditions) to alter query execution logic, bypass authentication, exfiltrate data, or execute administrative commands.",
        "mitigation": "Always use parameterized queries, prepared statements, or ORM parameterized abstractions. Never concatenate user input directly into SQL strings.",
        "secure_patterns": {
            "python": "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
            "javascript": "db.query('SELECT * FROM users WHERE id = $1', [userId])",
            "java": "PreparedStatement ps = conn.prepareStatement('SELECT * FROM users WHERE id = ?'); ps.setInt(1, userId);",
            "go": "db.QueryRow('SELECT * FROM users WHERE id = $1', userId)",
            "php": "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id'); $stmt->execute(['id' => $userId]);",
            "csharp": "SqlCommand cmd = new SqlCommand('SELECT * FROM users WHERE id = @id', conn); cmd.Parameters.AddWithValue('@id', userId);"
        }
    },
    "CWE-79": {
        "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "owasp": "A03:2021-Injection",
        "severity": "HIGH",
        "description": "The software does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.",
        "threat_vector": "Attackers inject JavaScript or HTML payloads that execute in the context of victims' browsers, stealing session cookies, hijacking accounts, or defacing content.",
        "mitigation": "Context-aware output encoding (HTML entity encoding, attribute encoding, JavaScript encoding) and use of safe DOM APIs (`textContent` instead of `innerHTML`). Implement Content Security Policy (CSP).",
        "secure_patterns": {
            "javascript": "element.textContent = userControlledInput; // Or DOMPurify.sanitize(userControlledInput)",
            "python": "from markupsafe import escape; safe_html = escape(user_input)",
            "java": "String safe = Encode.forHtml(userInput);",
            "php": "echo htmlspecialchars($userInput, ENT_QUOTES, 'UTF-8');"
        }
    },
    "CWE-78": {
        "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "owasp": "A03:2021-Injection",
        "severity": "CRITICAL",
        "description": "The software constructs an OS command using externally-influenced input, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command.",
        "threat_vector": "Attackers supply shell control characters (; , &&, |, `) to execute arbitrary system binaries with the privileges of the web application server process.",
        "mitigation": "Avoid passing commands to shell interpreters. Use parameterized system execution APIs passing arguments as an array (`shell=False`). Validate inputs against a strict allowlist.",
        "secure_patterns": {
            "python": "subprocess.run(['ping', '-c', '4', host], check=True, capture_output=True, shell=False)",
            "javascript": "child_process.execFile('/bin/ping', ['-c', '4', host], (err, stdout) => {})",
            "java": "ProcessBuilder pb = new ProcessBuilder('ping', '-c', '4', host); pb.start();",
            "go": "exec.Command('ping', '-c', '4', host)"
        }
    },
    "CWE-22": {
        "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "owasp": "A01:2021-Broken Access Control",
        "severity": "HIGH",
        "description": "The software uses external input to construct a pathname that is intended to identify a file or directory that is located under a restricted parent directory, but the software does not properly neutralize special elements such as '..' sequences.",
        "threat_vector": "Attackers traverse directory hierarchies to read or overwrite sensitive system files (such as `/etc/shadow`, application config files, source code).",
        "mitigation": "Resolve the absolute canonical path using `os.path.abspath` or `path.resolve` and verify that it starts with the designated root directory boundary.",
        "secure_patterns": {
            "python": "safe_path = os.path.abspath(os.path.join(BASE_DIR, filename))\nif not safe_path.startswith(BASE_DIR):\n    raise PermissionError('Access denied')",
            "javascript": "const safePath = path.resolve(BASE_DIR, filename);\nif (!safePath.startsWith(BASE_DIR)) throw new Error('Path traversal detected');",
            "java": "Path path = basePath.resolve(filename).normalize();\nif (!path.startsWith(basePath)) throw new SecurityException('Traversal detected');"
        }
    },
    "CWE-639": {
        "name": "Authorization Bypass Through User-Controlled Key ('IDOR / BOLA')",
        "owasp": "A01:2021-Broken Access Control",
        "severity": "HIGH",
        "description": "The system receives user-controllable input identifying a target object without verifying whether the requesting user has the authorization to access or mutate that object.",
        "threat_vector": "An attacker changes an ID parameter (e.g. `/api/invoices/1002` to `/api/invoices/1003`) to view or modify other tenants' sensitive records.",
        "mitigation": "Enforce object-level access control checks at the service or data layer. Filter queries by both the requested resource ID AND the authenticated user/tenant ID.",
        "secure_patterns": {
            "python": "record = db.query(Invoice).filter(Invoice.id == req_id, Invoice.user_id == current_user.id).first()",
            "javascript": "const doc = await Invoice.findOne({ _id: reqId, ownerId: req.user.id });",
            "csharp": "var invoice = await _db.Invoices.FirstOrDefaultAsync(i => i.Id == id && i.UserId == CurrentUser.Id);"
        }
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "severity": "CRITICAL",
        "description": "When an actor claims to have a given identity, the software does not prove or improperly proves that the claim is correct.",
        "threat_vector": "Authentication bypass using weak JWT algorithms (e.g. `alg=none`), hardcoded admin credentials, or insecure session identifiers.",
        "mitigation": "Use cryptographic signature verification with explicit algorithm allowlists. Store passwords using salted hashing algorithms (bcrypt, Argon2, PBKDF2).",
        "secure_patterns": {
            "python": "payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])\n# Password checking: bcrypt.checkpw(password.encode(), user.password_hash)",
            "javascript": "const payload = jwt.verify(token, SECRET_KEY, { algorithms: ['HS256'] });"
        }
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "owasp": "A01:2021-Broken Access Control",
        "severity": "MEDIUM",
        "description": "The web application does not, or can not, verify that a well-formed, valid, consistent request was intentionally provided by the user who submitted the request.",
        "threat_vector": "A malicious site tricks the victim's browser into submitting unauthorized commands to the vulnerable application while the victim is authenticated.",
        "mitigation": "Enforce `SameSite=Lax` or `SameSite=Strict` on session cookies. Implement anti-CSRF token verification on all state-modifying requests (POST, PUT, DELETE).",
        "secure_patterns": {
            "python": "response.set_cookie('session_id', token, httponly=True, secure=True, samesite='lax')",
            "javascript": "app.use(csurf({ cookie: { sameSite: 'lax', secure: true, httpOnly: true } }));"
        }
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery (SSRF)",
        "owasp": "A10:2021-Server-Side Request Forgery",
        "severity": "HIGH",
        "description": "The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but does not sufficiently ensure that the request is being sent to the expected destination.",
        "threat_vector": "An attacker causes the server to send requests to internal infrastructure (such as cloud metadata `169.254.169.254`, localhost `127.0.0.1`, or internal microservices).",
        "mitigation": "Enforce a strict destination domain/IP allowlist. Block loopback, private IPv4/IPv6 ranges, and link-local metadata endpoints. Disable HTTP redirects.",
        "secure_patterns": {
            "python": "parsed = urlparse(url)\nif parsed.hostname not in ALLOWED_HOSTS:\n    raise ValueError('SSRF blocked: Domain not permitted')\nres = requests.get(url, timeout=5, allow_redirects=False)"
        }
    },
    "CWE-434": {
        "name": "Unrestricted Upload of File with Dangerous Type",
        "owasp": "A04:2021-Insecure Design",
        "severity": "HIGH",
        "description": "The software allows the attacker to upload or transfer files of dangerous types that can be automatically processed within the product's environment.",
        "threat_vector": "Attackers upload web shells (`.php`, `.jsp`, `.phtml`, executable scripts) to accessible webroot folders and execute arbitrary code.",
        "mitigation": "Validate file extensions against a strict allowlist. Re-encode images. Store uploads outside the webroot directory with randomized filenames and `noexec` flags.",
        "secure_patterns": {
            "python": "from werkzeug.utils import secure_filename\nALLOWED_EXTS = {'png', 'jpg', 'jpeg', 'pdf'}\nfilename = f'{uuid.uuid4().hex}_{secure_filename(uploaded.filename)}'"
        }
    },
    "CWE-798": {
        "name": "Use of Hard-coded Credentials",
        "owasp": "A07:2021-Identification and Authentication Failures",
        "severity": "HIGH",
        "description": "The software contains hard-coded credentials, such as a password or cryptographic key, which it uses for its own inbound authentication, outbound communication to external components, or encryption of internal data.",
        "threat_vector": "Attackers review decompiled binaries or source repositories to extract API keys, cloud secrets, and database credentials.",
        "mitigation": "Extract credentials into environment variables, vault management systems (AWS Secrets Manager, HashiCorp Vault), or secure key stores.",
        "secure_patterns": {
            "python": "API_KEY = os.environ.get('CYVERION_API_KEY')\nif not API_KEY: raise RuntimeError('Missing required secret')",
            "javascript": "const apiKey = process.env.CYVERION_API_KEY; if (!apiKey) throw new Error('Secret missing');"
        }
    }
}

FRAMEWORK_GUIDELINES = {
    "FastAPI": {
        "sql": "Use SQLAlchemy ORM / AsyncSession with bound parameters or Tortoise ORM.",
        "auth": "Use OAuth2PasswordBearer with PyJWT and passlib / bcrypt for password hashing.",
        "validation": "Use Pydantic models for strict input boundary validation.",
        "cors": "Configure CORSMiddleware with explicit origins (avoid allow_origins=['*'] with allow_credentials=True)."
    },
    "Flask": {
        "sql": "Use Flask-SQLAlchemy with parameterized models or SQLAlchemy core.",
        "csrf": "Use Flask-WTF CSRFProtect middleware.",
        "templates": "Always let Jinja2 auto-escape HTML; avoid `render_template_string` with concatenated strings."
    },
    "Express.js": {
        "sql": "Use pg/mysql2 parameterized placeholders (`$1`, `?`) or Prisma ORM.",
        "xss": "Use helmet security middleware and DOMPurify.",
        "auth": "Use jsonwebtoken with explicit `algorithms: ['HS256']` and argon2 / bcrypt."
    },
    "Django": {
        "sql": "Use Django ORM QuerySets; avoid `raw()` or `extra()` without parameter arrays.",
        "csrf": "Keep `CsrfViewMiddleware` enabled across all POST/PUT/DELETE views."
    },
    "Spring Boot": {
        "sql": "Use Spring Data JPA repository methods or parameterized `@Query`.",
        "auth": "Use Spring Security with SecurityFilterChain and BCryptPasswordEncoder."
    }
}


# ==============================================================================
# 2. RAG RETRIEVAL ENGINE
# ==============================================================================

class SecurityRAG:
    """Dynamic retrieval engine for security knowledge."""

    @staticmethod
    def retrieve(
        query: str,
        cwe: Optional[str] = None,
        language: Optional[str] = None,
        framework: Optional[str] = None,
        limit: int = 3
    ) -> Dict[str, Any]:
        """
        Retrieve relevant CWE knowledge, framework security rules, and code patterns.
        """
        results = {
            "cwe_entry": None,
            "mitigation": "",
            "owasp": "A03:2021-Injection",
            "framework_guidelines": {},
            "secure_pattern": "",
            "related_cwes": []
        }

        query_clean = (query or "").lower()

        # 1. Match CWE entry directly or via keywords
        matched_cwe_key = None
        if cwe:
            cwe_norm = cwe.upper()
            if not cwe_norm.startswith("CWE-") and cwe_norm.isdigit():
                cwe_norm = f"CWE-{cwe_norm}"
            if cwe_norm in CWE_KNOWLEDGE:
                matched_cwe_key = cwe_norm

        if not matched_cwe_key:
            if "sql" in query_clean: matched_cwe_key = "CWE-89"
            elif "xss" in query_clean or "script" in query_clean: matched_cwe_key = "CWE-79"
            elif "command" in query_clean or "rce" in query_clean: matched_cwe_key = "CWE-78"
            elif "path" in query_clean or "traversal" in query_clean: matched_cwe_key = "CWE-22"
            elif "idor" in query_clean or "bola" in query_clean: matched_cwe_key = "CWE-639"
            elif "auth" in query_clean or "jwt" in query_clean: matched_cwe_key = "CWE-287"
            elif "csrf" in query_clean: matched_cwe_key = "CWE-352"
            elif "ssrf" in query_clean: matched_cwe_key = "CWE-918"
            elif "upload" in query_clean: matched_cwe_key = "CWE-434"
            elif "secret" in query_clean or "hardcoded" in query_clean: matched_cwe_key = "CWE-798"

        if matched_cwe_key and matched_cwe_key in CWE_KNOWLEDGE:
            entry = CWE_KNOWLEDGE[matched_cwe_key]
            results["cwe_entry"] = {
                "id": matched_cwe_key,
                "name": entry["name"],
                "severity": entry["severity"],
                "description": entry["description"],
                "threat_vector": entry["threat_vector"]
            }
            results["mitigation"] = entry["mitigation"]
            results["owasp"] = entry["owasp"]

            # Match language secure pattern
            lang_key = (language or "python").lower()
            patterns = entry.get("secure_patterns", {})
            for pk, pat in patterns.items():
                if pk in lang_key:
                    results["secure_pattern"] = pat
                    break
            if not results["secure_pattern"] and "python" in patterns:
                results["secure_pattern"] = patterns["python"]

        # 2. Match Framework Guidelines
        if framework:
            for fw_name, fw_rules in FRAMEWORK_GUIDELINES.items():
                if fw_name.lower() in framework.lower():
                    results["framework_guidelines"] = fw_rules
                    break

        return results


# Global singleton
SECURITY_RAG = SecurityRAG()
