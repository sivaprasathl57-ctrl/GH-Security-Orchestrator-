"""
Module 2 — Source Code Agent

When a project folder is uploaded instead of (or alongside) a live target
URL, this agent scans the real uploaded source files for the same 8
vulnerability categories the live agents test for, and points to the exact
file + line, with a short suggested-fix code snippet (guidance only — never
auto-applied to the user's files, and never AI-generated — every suggestion
below is a static, deterministic template picked by rule id).

Two detection strategies are combined here, matching how a human reviewer
actually works:

  1. Data-flow / taint tracking (taint_scanner.py) for XSS, SQL Injection,
     Path Traversal, and SSRF — bugs that are only real if a value that
     originated from user input reaches a dangerous sink unsanitized. A
     flat single-line regex can't tell a real bug from a hardcoded safe
     string; the taint scanner traces the variable across lines the way a
     reviewer would, and reports the trace (source line -> sink line) as
     evidence.

  2. Structural / presence-absence checks (this file) for CSRF, IDOR,
     Auth & Authorization, SSRF file-upload, and Security Misconfiguration
     — bugs that are about something *missing* (a token, a check, a
     hardening flag) rather than a value flowing somewhere, so a single
     line genuinely is the whole story for these.

Language-agnostic, pattern-based (grep-with-context, in the spirit of
Semgrep/Bandit's simpler rules) covering common idioms across Python,
JavaScript/TypeScript/Node, PHP, Java, and Ruby. Like any pattern-based
scanner it will have false positives/negatives — it's a strong triage aid
pointing you at exactly where to look, not a certified guarantee.
"""
from __future__ import annotations

import os
import re

from . import taint_scanner
from .language_adapters import GLOBAL_ADAPTER_REGISTRY

MAX_FILE_BYTES = 1_500_000
SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    ".next", "vendor", ".agents", ".gemini", "backend", "agents"
}
SKIP_FILES = {
    "code_agent.py", "taint_scanner.py", "remediation_engine.py",
    "module2_orchestrator.py", "ml_agent.py"
}
CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java",
    ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx",
    ".go", ".rb", ".rake", ".gemspec", ".cs", ".html"
}

TAINT_TRACKED_AGENTS = {"xss", "sqli", "path_traversal", "ssrf_upload"}

# Structural / presence-absence rules only — see module docstring for why
# XSS/SQLi/Path Traversal/outbound-SSRF are handled by taint_scanner.py
# instead of a flat regex here.
CODE_RULES = [
    # ===================== CSRF =====================
    dict(id="CODE-CSRF-001", agent="csrf", cwe="CWE-352", severity="high",
         title="CSRF protection explicitly disabled",
         pattern=r'(?i)(@csrf_exempt|csrf_protect\s*=\s*False|enable_csrf\s*:\s*false|wtforms\.CSRF\s*=\s*False)',
         recommendation="Remove the CSRF exemption; every state-changing endpoint should require a valid CSRF token.",
         suggestion="# ensure CSRF protection is active; ensure the form includes {{ form.csrf_token }} / a hidden csrf_token field"),
    dict(id="CODE-CSRF-002", agent="csrf", cwe="CWE-352", severity="medium",
         title="Cookie set without SameSite attribute",
         pattern=r'(?i)set_cookie\s*\((?![^)]*samesite)[^)]*\)',
         recommendation="Set SameSite=Lax/Strict (and Secure) on session/auth cookies as a CSRF backstop.",
         suggestion="resp.set_cookie('session', value, httponly=True, secure=True, samesite='Lax')"),

    # ===================== IDOR =====================
    dict(id="CODE-IDOR-001", agent="idor", cwe="CWE-639", severity="high",
         title="Object fetched by request-supplied ID with no visible ownership filter",
         pattern=r'(?i)\.objects\.get\s*\(\s*(pk|id)\s*=\s*request\.(GET|POST|args)',
         recommendation="Filter by the authenticated user/owner in the same query, not just by the object's primary key.",
         suggestion="Invoice.objects.get(id=invoice_id, owner=request.user)  # not .get(id=invoice_id) alone"),
    dict(id="CODE-IDOR-002", agent="idor", cwe="CWE-639", severity="high",
         title="Express handler fetches a record by req.params id with no ownership check",
         pattern=r'(?i)find(One|ById)\s*\(\s*req\.params\.',
         recommendation="After fetching, verify the record belongs to the authenticated user before returning it.",
         suggestion="if (record.userId !== req.user.id) return res.status(403).json({error: 'forbidden'});"),
    dict(id="CODE-IDOR-003", agent="idor", cwe="CWE-639", severity="medium",
         title="Route path parameter used directly as a database lookup key",
         pattern=r'(?i)(findById|getById|find_by_id)\s*\(\s*(request\.|req\.)(args|params)',
         recommendation="Re-check authorization for the specific object on every fetch, not just that the caller is logged in.",
         suggestion="record = get_object_or_404(Model, id=object_id, owner=current_user)"),

    # ===================== Auth & Authorization =====================
    dict(id="CODE-AUTH-001", agent="auth", cwe="CWE-347", severity="critical",
         title="JWT verification disabled or alg=none accepted",
         pattern=r'(?i)(verify_signature[\'"]?\s*:\s*False|algorithms\s*=\s*\[\s*[\'"]none[\'"]|verify\s*=\s*False)',
         recommendation="Always verify JWT signatures and explicitly allow-list strong algorithms; reject 'none'.",
         suggestion="jwt.decode(token, SECRET_KEY, algorithms=['HS256'])  # reject unverified algorithms"),
    dict(id="CODE-AUTH-002", agent="auth", cwe="CWE-798", severity="critical",
         title="Hardcoded default admin credential check",
         pattern=r'(?i)(username|user)\s*==\s*[\'"]admin[\'"].{0,40}(password|pass)\s*==\s*[\'"]',
         recommendation="Remove hardcoded credential checks; validate against a hashed credential store.",
         suggestion="if bcrypt.checkpw(password.encode(), user.password_hash): ...  # not a hardcoded literal"),
    dict(id="CODE-AUTH-003", agent="auth", cwe="CWE-208", severity="medium",
         title="Password compared with a non-constant-time operator",
         pattern=r'(?i)password\s*==\s*(request\.|input_password|user_input|req\.)',
         recommendation="Use a constant-time comparison for secrets to avoid timing side-channels.",
         suggestion="hmac.compare_digest(stored_hash, computed_hash)  # or bcrypt.checkpw(), not == "),
    dict(id="CODE-AUTH-004", agent="auth", cwe="CWE-614", severity="medium",
         title="Session cookie hardening explicitly disabled",
         pattern=r'(?i)(SESSION_COOKIE_SECURE\s*=\s*False|httponly\s*=\s*False|secure\s*:\s*false)',
         recommendation="Set Secure, HttpOnly, and SameSite on every session/auth cookie.",
         suggestion="app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')"),

    # ===================== SSRF & File Upload (structural — not a data-flow sink) =====================
    dict(id="CODE-UPLOAD-001", agent="ssrf_upload", cwe="CWE-434", severity="high",
         title="Uploaded file saved using the client-supplied filename directly",
         pattern=r'(?i)\.save\s*\(\s*(os\.path\.join\([^)]*\.filename|file\.filename)\)',
         recommendation="Sanitize the filename and validate extension/content type before saving; store outside the webroot.",
         suggestion="filename = secure_filename(file.filename); "
                    "if not filename.lower().endswith(ALLOWED_EXTS): abort(400)\nfile.save(os.path.join(UPLOAD_DIR, filename))"),

    # ===================== Security Misconfiguration =====================
    dict(id="CODE-MISCONFIG-001", agent="misconfig", cwe="CWE-16", severity="medium",
         title="Debug mode enabled in framework config",
         pattern=r'(?i)(DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)',
         recommendation="Disable debug mode in production — it can leak stack traces, source code, and secrets.",
         suggestion="app.run(debug=False)  # or DEBUG = False in settings for production"),
    dict(id="CODE-MISCONFIG-002", agent="misconfig", cwe="CWE-942", severity="medium",
         title="Overly permissive CORS policy (wildcard origin)",
         pattern=r'(?i)(Access-Control-Allow-Origin[\'"]?\s*[:=]\s*[\'"]\*|allow_origins\s*=\s*\[\s*[\'"]\*[\'"])',
         recommendation="Restrict CORS to an explicit allow-list of trusted origins, especially if credentials are allowed.",
         suggestion="allow_origins=['https://app.example.com']  # not ['*'], especially with allow_credentials=True"),
    dict(id="CODE-MISCONFIG-003", agent="misconfig", cwe="CWE-295", severity="high",
         title="TLS certificate verification disabled",
         pattern=r'(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\'"]?0)',
         recommendation="Never disable TLS verification; fix the underlying certificate/trust-chain issue instead.",
         suggestion="requests.get(url, verify=True)  # ensure TLS verification is enabled"),
    dict(id="CODE-MISCONFIG-004", agent="misconfig", cwe="CWE-798", severity="critical",
         title="Hardcoded credential / API key in source",
         pattern=r'(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*[\'"][A-Za-z0-9_\-\/+]{8,}[\'"]',
         recommendation="Move secrets to environment variables or a secrets manager; never commit credentials to source.",
         suggestion="api_key = os.environ['API_KEY']  # avoid hardcoding secrets"),
    dict(id="CODE-AUTH-005", agent="auth", cwe="CWE-285", severity="high",
         title="Missing authorization check on administrative route",
         pattern=r'(?is)@app\.route\(\s*[\'"][^\'"]*(?:admin|delete|block|unblock|explore|modify)[^\'"]*[^\n]*?\)\s*(?![^#]{0,400}?(?:session|login_required|current_user|g\.user|jwt_required|authorized))\s*(?:@[^\n]+\n\s*)*def\s+\w+\([^)]*\):',
         recommendation="Apply authentication and authorization decorators (e.g., @login_required) or check session/roles inside the handler.",
         suggestion="@app.route('/admin')\n@login_required\ndef admin():\n    if not current_user.is_admin: abort(403)"),
    dict(id="CODE-AUTH-006", agent="auth", cwe="CWE-287", severity="high",
         title="Placeholder or missing authentication logic",
         pattern=r'(?i)#\s*(?:todo|fixme|add|placeholder|implement)\b.{0,60}(?:auth|login|verify|credential|password)',
         recommendation="Implement actual authentication verification logic, password hashing, and session management.",
         suggestion="# Verify password hash against DB using bcrypt.checkpw"),
    dict(id="CODE-AUTH-007", agent="auth", cwe="CWE-338", severity="medium",
         title="Use of cryptographically weak RNG for sensitive value",
         pattern=r'(?i)(?:\w*(?:api_key|secret|password|token|otp|credential)\w*\s*=\s*.*?\brandom\.(?:random|randint|choice|randrange)\b|\brandom\.(?:random|randint|choice)\s*\([^)]*(?:token|password|secret|otp))',
         recommendation="Use `secrets` module (Python) or a CSPRNG for generating tokens, passwords, and OTPs.",
         suggestion="import secrets; generated_otp = str(secrets.randbelow(900000) + 100000)"),
    dict(id="CODE-MISCONFIG-005", agent="misconfig", cwe="CWE-532", severity="medium",
         title="Sensitive data exposure in console/logs",
         pattern=r'(?i)(?:print|console\.log|logging\.(?:info|debug|warn|warning|error))\s*\([^)]*(?:api_key|password|secret|token|otp)\b',
         recommendation="Avoid printing or logging sensitive parameters like API keys, passwords, session tokens, or OTPs.",
         suggestion="# remove print statements that leak credentials/OTPs"),
]

_COMPILED = [{**r, "regex": re.compile(r["pattern"])} for r in CODE_RULES]

AGENT_LABELS = {
    "xss": "Cross-Site Scripting (XSS)",
    "sqli": "SQL Injection",
    "csrf": "CSRF",
    "idor": "IDOR",
    "path_traversal": "Path Traversal / LFI",
    "auth": "Authentication & Authorization",
    "ssrf_upload": "SSRF & File Upload",
    "misconfig": "Security Misconfiguration",
}


def _walk_files(root_dir: str) -> list:
    files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fname in filenames:
            if fname in SKIP_FILES:
                continue
            ext = os.path.splitext(fname)[1].lower()
            if ext not in CODE_EXTENSIONS:
                continue
            fpath = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(fpath, root_dir)
            norm_rel = rel_path.replace("\\", "/")
            if any(p in norm_rel.split("/") for p in ("backend", "agents", "tests", ".git", ".agents", ".gemini")):
                continue
            try:
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            files.append((fpath, rel_path))
    return files


def _scan_text_structural(rules, text: str, rel_path: str) -> list:
    base_file = os.path.basename(rel_path)
    if base_file in SKIP_FILES:
        return []
    findings = []
    lines = text.splitlines()
    for rule in rules:
        for match in rule["regex"].finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            snippet = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else match.group(0)
            findings.append({
                "rule_id": rule["id"],
                "agent": rule["agent"],
                "agent_label": AGENT_LABELS[rule["agent"]],
                "cwe": rule["cwe"],
                "title": rule["title"],
                "severity": rule["severity"],
                "description": f'Source code pattern matched for {rule["title"]} ({rule["cwe"]}) at {rel_path}:{line_no}.',
                "recommendation": rule["recommendation"],
                "file_path": rel_path,
                "line": line_no,
                "param": None,
                "method": None,
                "url": None,
                "evidence": {"code_snippet": snippet[:300]},
                "suggested_fix": rule["suggestion"],
                "finding_type": "source_code",
            })
    return findings


def scan_directory(root_dir: str, agent_keys=None) -> list:
    """Scan every real source file under root_dir across all supported languages
    (Python, JS, TS, Java, PHP, C, C++, Go, Ruby, C#) using multi-language adapters,
    structural AST rules, and taint tracking. Returns normalized 15-attribute findings.
    """
    wanted = set(agent_keys) if agent_keys else set(AGENT_LABELS.keys())
    structural_rules = [r for r in _COMPILED if r["agent"] in wanted]
    taint_agent_keys = wanted & TAINT_TRACKED_AGENTS

    # Map agent key to general category for adapter filtering
    category_map = {
        "xss": {"xss"},
        "sqli": {"sqli"},
        "cmdi": {"cmdi"},
        "path_traversal": {"path_traversal"},
        "auth": {"auth", "secrets"},
        "misconfig": {"misconfig", "crypto"},
        "ssrf_upload": {"ssrf", "upload"},
        "deserialization": {"deserialization"},
        "csrf": {"csrf"},
        "idor": {"idor"},
    }

    allowed_categories = set()
    for w in wanted:
        allowed_categories.update(category_map.get(w, {w}))

    all_findings = []
    seen_dedup = set()

    for fpath, rel_path in _walk_files(root_dir):
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue

        raw_findings = []
        if structural_rules:
            raw_findings.extend(_scan_text_structural(structural_rules, text, rel_path))
        if taint_agent_keys:
            raw_findings.extend(taint_scanner.scan_file(text, rel_path, agent_keys=taint_agent_keys))

        # Run language-specific adapters for all 10 supported languages
        adapter_findings = GLOBAL_ADAPTER_REGISTRY.scan_file(rel_path, text)
        for af in adapter_findings:
            if af.category in allowed_categories or not wanted:
                af_dict = af.to_dict()
                # Map category back to standard Module 2 agent key
                cat = af.category.lower()
                if cat in ("secrets", "crypto"):
                    af_dict["agent"] = "misconfig" if cat == "crypto" else "auth"
                elif cat == "cmdi":
                    af_dict["agent"] = "path_traversal"
                elif cat == "deserialization":
                    af_dict["agent"] = "misconfig"
                elif cat in AGENT_LABELS:
                    af_dict["agent"] = cat
                else:
                    af_dict["agent"] = "misconfig"
                af_dict["agent_label"] = AGENT_LABELS.get(af_dict["agent"], af_dict["agent"].title())
                raw_findings.append(af_dict)

        # Normalize and deduplicate findings with full 15 attributes
        for f in raw_findings:
            line = f.get("line") or f.get("line_start") or 1
            dedup_key = (f.get("file_path", rel_path), line, f.get("cwe", ""), f.get("title", ""))
            if dedup_key in seen_dedup:
                continue
            seen_dedup.add(dedup_key)

            snippet = ""
            if isinstance(f.get("evidence"), dict):
                snippet = f["evidence"].get("code_snippet", "")
            elif f.get("evidence"):
                snippet = str(f.get("evidence"))
            elif f.get("code_snippet"):
                snippet = str(f.get("code_snippet"))

            # Normalize to 15 mandatory attributes
            norm_finding = {
                "id": f.get("id") or f"VULN-{f.get('cwe', 'CWE')}-{line}",
                "finding_id": f.get("finding_id") or f.get("id") or f"VULN-{f.get('cwe', 'CWE')}-{line}",
                "title": f.get("title", "Security Vulnerability"),
                "cwe": f.get("cwe", "CWE-General"),
                "severity": (f.get("severity") or "MEDIUM").upper(),
                "confidence": float(f.get("confidence", 0.95)),
                "file_path": rel_path.replace("\\", "/"),
                "line": line,
                "line_start": f.get("line_start", line),
                "line_end": f.get("line_end", line),
                "code_snippet": snippet[:500],
                "vulnerable_code": snippet[:500],
                "technical_explanation": f.get("technical_explanation") or f.get("description") or f"Vulnerability detected at {rel_path}:{line}.",
                "root_cause": f.get("root_cause") or "Unsanitized user-controlled input reaching an unvalidated execution sink.",
                "attack_scenario": f.get("attack_scenario") or "An attacker injects malicious payload data to alter execution control flow.",
                "security_impact": f.get("security_impact") or "Confidentiality, integrity, or system availability compromise.",
                "evidence": f.get("evidence") if isinstance(f.get("evidence"), dict) else {"code_snippet": snippet[:500]},
                "recommendation": f.get("recommendation") or f.get("recommended_remediation") or "Sanitize inputs and use parameterized APIs.",
                "recommended_remediation": f.get("recommended_remediation") or f.get("recommendation") or "Sanitize inputs and use parameterized APIs.",
                "verification_procedure": f.get("verification_procedure") or "1. Apply context-aware patch. 2. Verify syntax and run security test to confirm rule no longer matches.",
                "status": f.get("status") or "New",
                "lifecycle": f.get("status") or "New",
                "suggested_fix": f.get("suggested_fix"),
                "finding_type": "source_code",
                "agent": f.get("agent", "dast"),
                "agent_label": f.get("agent_label", "Security Agent"),
                "cvss_score": f.get("cvss_score", 7.5),
                "cvss_vector": f.get("cvss_vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                "fingerprint": f.get("fingerprint") or ""
            }
            all_findings.append(norm_finding)

    return all_findings


def scan_category(agent_key: str, root_dir: str) -> list:
    """Convenience wrapper the orchestrator calls once per selected agent
    so it can emit a per-category progress event, same as the live agents."""
    return scan_directory(root_dir, agent_keys={agent_key})

