"""
CYVERION Module 2 — Autonomous Offline AI Secure Fix Engine (No API Key Required)

Fully offline AI assistant that delivers world-class VAPT vulnerability analysis,
accurate machine-learning code classification, concrete source-code patches,
and deployment decision guidance on-device with zero external cloud dependencies.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Optional, Tuple

try:
    from .security_rules import analyze_security_rules
    from .auto_rewriter import try_auto_rewrite
except ImportError:
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from security_rules import analyze_security_rules
    from auto_rewriter import try_auto_rewrite


CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ML_DIR = os.path.dirname(CURRENT_DIR)
MODEL_JSON_PATH = os.path.join(ML_DIR, "models", "code_security_model.json")
MODEL_PATH = os.path.join(ML_DIR, "models", "code_security_model.pkl")
METADATA_PATH = os.path.join(ML_DIR, "models", "model_metadata.json")

_MODEL = None
_MODEL_LOAD_ATTEMPTED = False

CATEGORY_TITLES = {
    "sql_injection": "SQL Injection (CWE-89)",
    "xss": "Cross-Site Scripting (XSS / CWE-79)",
    "command_injection": "Command Injection / RCE (CWE-78)",
    "path_traversal": "Path Traversal & LFI (CWE-22)",
    "auth_vulnerability": "Broken Authentication & Authorization (CWE-287 / CWE-347)",
    "idor": "Insecure Direct Object Reference / BOLA (CWE-639)",
    "csrf": "Cross-Site Request Forgery (CSRF / CWE-352)",
    "ssrf_upload": "SSRF & Unrestricted File Upload (CWE-918 / CWE-434)",
    "security_misconfig": "Security Misconfiguration (CWE-16 / CWE-942)",
    "insecure_crypto_secret": "Insecure Cryptography & Hardcoded Secrets (CWE-798 / CWE-338)",
    "secure_code": "Hardened & Secure Implementation",
    "security_issue": "General Security Vulnerability",
}


def load_model():
    """Lazily load the offline trained security model (Pure Python or joblib)."""
    global _MODEL, _MODEL_LOAD_ATTEMPTED
    if _MODEL_LOAD_ATTEMPTED:
        return _MODEL
    _MODEL_LOAD_ATTEMPTED = True

    # 1. Try pure Python JSON model (no C-extension / scipy dependencies)
    if os.path.exists(MODEL_JSON_PATH):
        try:
            try:
                from ml.training.train_model import PureTfidfClassifier
            except ImportError:
                from backend.ml.training.train_model import PureTfidfClassifier
            with open(MODEL_JSON_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            _MODEL = PureTfidfClassifier.from_dict(data)
            print(f"[Offline AI] Pure Python AI model successfully loaded from {MODEL_JSON_PATH}")
            return _MODEL
        except Exception as e:
            print(f"[Offline AI] Error loading JSON model: {e}")

    # 2. Fall back to PKL if available
    try:
        import joblib
        if os.path.exists(MODEL_PATH):
            _MODEL = joblib.load(MODEL_PATH)
            print(f"[Offline AI] Model successfully loaded from {MODEL_PATH}")
    except Exception as e:
        print(f"[Offline AI] Error loading PKL model: {e}")
        _MODEL = None
    return _MODEL


def get_model_metadata() -> Dict[str, Any]:
    """Retrieve training status, sample metrics, and accuracy."""
    if os.path.exists(METADATA_PATH):
        try:
            with open(METADATA_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass

    model = load_model()
    if model is not None:
        classes = getattr(model, "classes", None) or list(getattr(model, "classes_", []))
        return {
            "status": "fully_trained",
            "offline_ready": True,
            "no_api_key_required": True,
            "classes": classes,
            "class_count": len(classes),
            "algorithm": "Pure Python Multi-scale TF-IDF + Softmax-Cosine Classifier",
        }
    return {
        "status": "not_loaded",
        "offline_ready": False,
        "no_api_key_required": True,
    }


def classify_snippet(text: str) -> Tuple[Optional[str], Optional[float]]:
    """Classify a code snippet or prompt using the trained model."""
    model = load_model()
    if model is None or not text.strip():
        return None, None
    try:
        if hasattr(model, "predict_proba"):
            probas = model.predict_proba(text)
            if isinstance(probas, dict):
                top_cls = max(probas, key=probas.get)
                conf = float(probas[top_cls] * 100)
                return top_cls, conf
            else:
                pred = str(model.predict([text])[0])
                conf = float(max(probas[0]) * 100)
                return pred, conf
        elif hasattr(model, "predict"):
            res = model.predict(text)
            pred = str(res[0] if isinstance(res, (list, tuple)) else res)
            return pred, 90.0
    except Exception as e:
        print(f"[Offline AI] Snippet classification error: {e}")
    return None, None



def looks_like_code(text: str) -> bool:
    """Detect if the input prompt represents source code or attack payload."""
    if not text or len(text.strip()) < 4:
        return False
    signals = 0
    clean = text.strip()
    if re.search(r"[\(\)]", clean):
        signals += 1
    if re.search(r"[=;{}<>\[\]]", clean):
        signals += 1
    if re.search(
        r"\b(def|function|SELECT|INSERT|UPDATE|DELETE|import|require|include|os\.|cursor\.|open\(|execute|exec|system|child_process|jwt\.|requests\.|chmod|eval|subprocess)\b",
        clean,
        re.IGNORECASE,
    ):
        signals += 2
    if "\n" in clean:
        signals += 1
    if re.search(r"(\.\./|1=1|--|'|\"|<script|javascript:|/\*)", clean):
        signals += 1
    return signals >= 2


def _detect_category(finding: dict, prompt: str) -> str:
    """Determine the primary vulnerability category from finding metadata or prompt."""
    haystack = (
        f"{finding.get('agent', '')} {finding.get('agent_label', '')} {finding.get('title', '')} "
        f"{finding.get('cwe', '')} {finding.get('description', '')} {prompt}"
    ).lower()

    if any(k in haystack for k in ["sql", "cwe-89", "query", "select", "injection"]):
        return "sql_injection"
    if any(k in haystack for k in ["xss", "cwe-79", "cross-site script", "innerhtml", "document.write"]):
        return "xss"
    if any(k in haystack for k in ["command", "cwe-78", "rce", "os.system", "shell", "subprocess"]):
        return "command_injection"
    if any(k in haystack for k in ["path", "traversal", "lfi", "cwe-22", "directory traversal"]):
        return "path_traversal"
    if any(k in haystack for k in ["idor", "cwe-639", "bola", "object reference", "ownership"]):
        return "idor"
    if any(k in haystack for k in ["csrf", "cwe-352", "cross-site request", "samesite"]):
        return "csrf"
    if any(k in haystack for k in ["ssrf", "upload", "cwe-918", "cwe-434", "avatar"]):
        return "ssrf_upload"
    if any(k in haystack for k in ["auth", "jwt", "cwe-287", "cwe-347", "password", "token"]):
        return "auth_vulnerability"
    if any(k in haystack for k in ["secret", "cwe-798", "crypto", "cwe-338", "api_key", "hardcoded"]):
        return "insecure_crypto_secret"
    if any(k in haystack for k in ["misconfig", "cors", "tls", "debug", "cwe-16", "cwe-942"]):
        return "security_misconfig"

    # Fall back to ML model prediction on prompt
    pred, _ = classify_snippet(prompt)
    if pred and pred != "secure_code":
        return pred
    return "security_issue"


# ==============================================================================
# Specialized Offline Knowledge Responses
# ==============================================================================

def _build_explain_response(finding: dict, category: str) -> str:
    title = finding.get("title") or CATEGORY_TITLES.get(category, "Vulnerability Analysis")
    cwe = finding.get("cwe") or "CWE-Security"
    sev = (finding.get("severity") or "HIGH").upper()
    file_path = finding.get("file_path") or "Affected Component"
    line_no = finding.get("line") or 1

    lines = [
        f"### 🛡️ Vulnerability Threat & Risk Analysis: **{title}**\n",
        f"**Standard Classification:** `{cwe}` | **Severity:** `{sev}` | **Target:** `{file_path}:{line_no}`\n",
        "---",
        "#### 1. Technical Root Cause & Threat Vector"
    ]

    explanations = {
        "sql_injection": (
            "The application constructs database queries by dynamically concatenating or formatting "
            "untrusted user inputs directly into the SQL statement string. Because the input is not bound as a "
            "parameter, attacker-supplied characters (such as single quotes `'` or comments `--`) break out of "
            "the data context and alter query structure.\n\n"
            "- **Attacker Vector:** An attacker can inject SQL operators (e.g. `' OR '1'='1`) to bypass authentication, "
            "extract the entire database via UNION SELECT, or modify sensitive state.\n"
            "- **Business Impact:** Complete data breach, unauthorized administrative access, and potential database takeover."
        ),
        "xss": (
            "User-supplied data is reflected back into the application's HTML response or rendered via DOM sinks "
            "(such as `innerHTML` or `document.write`) without adequate contextual sanitization or HTML entity encoding.\n\n"
            "- **Attacker Vector:** An attacker injects malicious `<script>` tags or inline event handlers (`<img onerror=...>`). "
            "When a victim views the page, the payload executes in their browser under the application's origin.\n"
            "- **Business Impact:** Session hijacking (cookie theft), account takeover, credential harvesting, and DOM defacement."
        ),
        "command_injection": (
            "The application passes user input directly into system shell execution APIs (`os.system`, `child_process.exec`, "
            "`subprocess` with `shell=True`) without input validation or parameter array separation.\n\n"
            "- **Attacker Vector:** The attacker appends shell metacharacters (`;`, `&&`, `|`, `` ` ``) followed by arbitrary commands "
            "(e.g. `; cat /etc/passwd` or `; nc -e /bin/sh`).\n"
            "- **Business Impact:** Full Remote Code Execution (RCE), complete server compromise, and lateral movement across your network."
        ),
        "path_traversal": (
            "The application accesses file system resources using paths derived from user-supplied parameters without "
            "canonical path verification or sandbox constraints.\n\n"
            "- **Attacker Vector:** An attacker uses relative path traversal sequences (`../../`) to break out of the intended directory.\n"
            "- **Business Impact:** Arbitrary file disclosure (source code, environment variables, passwords, `/etc/shadow`), leading to total system compromise."
        ),
        "auth_vulnerability": (
            "The application possesses flaws in identity verification, password handling, or token authorization pipelines.\n\n"
            "- **Attacker Vector:** Exploits include unverified JWT tokens (`verify=False` or `alg=none`), hardcoded admin credentials, "
            "or plaintext password comparisons susceptible to timing attacks.\n"
            "- **Business Impact:** Complete authentication bypass, vertical privilege escalation, and unauthorized access to privileged endpoints."
        ),
        "idor": (
            "The application exposes internal database record IDs directly in requests (e.g., `/api/invoice/1054`) and retrieves records "
            "without validating whether the authenticated user is the legitimate owner.\n\n"
            "- **Attacker Vector:** An attacker alters the ID parameter to sequential or guessed values to inspect or delete other users' records.\n"
            "- **Business Impact:** Massive horizontal data exposure, privacy non-compliance (GDPR/HIPAA violations), and data tampering."
        ),
        "csrf": (
            "State-changing endpoints (such as `/api/account/transfer` or `/profile/update`) do not validate a secret anti-CSRF token, "
            "or cookies lack modern `SameSite=Lax/Strict` flags.\n\n"
            "- **Attacker Vector:** An attacker hosts a malicious website that triggers cross-origin POST requests to your application while the victim is logged in.\n"
            "- **Business Impact:** Unauthorized financial transactions, credential changes, and unwanted actions executed in the victim's session."
        ),
        "ssrf_upload": (
            "The server either initiates outbound HTTP connections to user-supplied URLs without restricting internal network ranges, "
            "or stores uploaded files directly into public directories without validating MIME types and extensions.\n\n"
            "- **Attacker Vector:** Attacker pivots to cloud metadata endpoints (`http://169.254.169.254/latest/meta-data/`) or uploads a webshell.\n"
            "- **Business Impact:** Internal infrastructure compromise, cloud credential theft, and remote server control."
        ),
        "security_misconfig": (
            "The application runs with insecure default configurations, such as debug mode enabled (`DEBUG=True`), permissive wildcard CORS (`*`), "
            "or disabled TLS certificate validation (`verify=False`).\n\n"
            "- **Attacker Vector:** Attackers read verbose stack traces disclosing source code or intercept communication via Man-in-the-Middle (MitM).\n"
            "- **Business Impact:** Information disclosure, cryptographic interception, and unauthorized cross-origin resource reads."
        ),
        "insecure_crypto_secret": (
            "The codebase contains hardcoded API keys/passwords, uses obsolete hash algorithms (MD5/SHA1), or employs weak pseudo-random generators (`random` instead of `secrets`).\n\n"
            "- **Attacker Vector:** Attackers extract keys from source repositories or predict sensitive tokens and OTPs.\n"
            "- **Business Impact:** Third-party cloud service compromise, token forgery, and credential exposure."
        ),
    }

    lines.append(explanations.get(category, (
        "This component matches known vulnerable coding patterns where untrusted data or insecure configuration "
        "undermines security controls. Reviewing the input validation and access boundaries is strongly recommended."
    )))

    lines.append("\n#### 2. Defense-in-Depth Prevention Strategy")
    lines.append("- Enforce strict allow-list input validation at the boundary.")
    lines.append("- Apply secure-by-default framework utilities (ORM parameterization, safe DOM APIs, CSPRNGs).")
    lines.append("- Perform automated regression testing on this component after applying remediation.")

    return "\n".join(lines)


def _build_fix_response(finding: dict, category: str) -> str:
    title = finding.get("title") or CATEGORY_TITLES.get(category, "Secure Fix")
    evidence = ""
    if isinstance(finding.get("evidence"), dict):
        evidence = finding["evidence"].get("code_snippet") or finding["evidence"].get("request") or ""
    elif isinstance(finding.get("evidence"), str):
        evidence = finding.get("evidence")

    lines = [
        f"### ⚡ Production-Grade Secure Remediation: **{title}**\n",
        "Here is the exact hardened implementation to replace the vulnerable pattern:\n",
    ]

    if evidence:
        lines.append(f"**Identified Vulnerable Code:**\n```\n{evidence[:250]}\n```\n")

    lines.append("**Hardened Implementation (Drop-In Solution):**\n")

    fixes = {
        "sql_injection": """```python
# 1. Python (psycopg2 / sqlite3 / MySQL) - Parameterized Query:
cursor.execute(
    "SELECT id, email, role FROM users WHERE username = %s AND status = %s",
    (username, "active")  # Passed as tuple parameters, never concatenated
)

# 2. Django / SQLAlchemy ORM:
user = User.objects.filter(username=username, status="active").first()

# 3. Node.js (pg / mysql2):
// const [rows] = await db.execute('SELECT * FROM users WHERE id = ?', [userId]);
```""",
        "xss": """```javascript
// 1. Safe DOM insertion (automatically escapes text content):
const container = document.getElementById("profile-name");
container.textContent = userInput; // SECURE: textContent encodes characters automatically

// 2. If HTML is strictly required, sanitize with DOMPurify:
import DOMPurify from "dompurify";
container.innerHTML = DOMPurify.sanitize(userHtmlContent);
```
```html
<!-- 3. Jinja2 / Django HTML template: -->
<div>{{ user_input }}</div>  {# Escaped automatically by default template engine #}
```""",
        "command_injection": """```python
# SECURE FIX: Use argument list with shell=False
import subprocess

# Pass parameters as an array of arguments, never a concatenated string
result = subprocess.run(
    ["ping", "-c", "4", "--", validated_ip],
    shell=False,        # NEVER use shell=True with untrusted inputs
    capture_output=True,
    text=True,
    check=True,
    timeout=10
)
```""",
        "path_traversal": """```python
import os

SAFE_BASE_DIR = os.path.abspath("/var/www/uploads")

def get_safe_filepath(user_filename: str) -> str:
    # 1. Sanitize the basename
    safe_name = os.path.basename(user_filename)
    # 2. Resolve the absolute target path
    target_path = os.path.abspath(os.path.join(SAFE_BASE_DIR, safe_name))
    # 3. Verify it does not escape the designated root
    if not target_path.startswith(SAFE_BASE_DIR):
        raise PermissionError("Path traversal attempt detected.")
    return target_path
```""",
        "auth_vulnerability": """```python
# 1. Secure JWT Verification:
import jwt

payload = jwt.decode(
    token,
    SECRET_KEY,
    algorithms=["HS256"],         # Explicitly allow strong algorithms only
    options={"verify_signature": True}  # Enforce cryptographic signature
)

# 2. Secure Password Verification:
import bcrypt
is_valid = bcrypt.checkpw(user_password.encode("utf-8"), stored_password_hash)
```""",
        "idor": """```python
# SECURE FIX: Always filter by the authenticated user's ID
user_id = request.user.id
record_id = request.params.get("id")

# Multi-tenant ownership constraint:
record = db.records.find_one({
    "_id": record_id,
    "owner_id": user_id  # Enforce ownership boundary in query
})
if not record:
    raise PermissionError("Access denied: You do not own this resource.")
```""",
        "csrf": """```python
# 1. Enforce Flask-WTF / CSRFProtect:
from flask_wtf.csrf import CSRFProtect
csrf = CSRFProtect(app)

# 2. Harden session cookies:
response.set_cookie(
    "session_id",
    session_value,
    httponly=True,   # Protect against JavaScript/XSS theft
    secure=True,     # Require HTTPS transmission
    samesite="Lax"   # Browser defends against CSRF cross-origin inclusion
)
```""",
        "ssrf_upload": """```python
# 1. File Upload Hardening:
from werkzeug.utils import secure_filename
import uuid

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".pdf"}

def handle_upload(uploaded_file):
    filename = secure_filename(uploaded_file.filename)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("Unsupported file format.")
    
    # Store with random UUID outside public webroot
    stored_name = f"{uuid.uuid4().hex}{ext}"
    uploaded_file.save(os.path.join(STORAGE_DIR, stored_name))
```""",
        "security_misconfig": """```python
# 1. Disable Debug Mode for Production:
app.config["DEBUG"] = False
app.config["TESTING"] = False

# 2. Restrict CORS to explicit trusted origins:
from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://your-domain.com"],  # Do NOT use ["*"]
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)
```""",
        "insecure_crypto_secret": """```python
# 1. Load secrets from Environment Variables or Secrets Manager:
import os
API_KEY = os.environ.get("PAYMENT_GATEWAY_API_KEY")

# 2. Use Cryptographically Secure PRNG for OTPs and Tokens:
import secrets
secure_token = secrets.token_urlsafe(32)
one_time_pin = str(secrets.randbelow(900000) + 100000)  # 6-digit CSPRNG
```""",
    }

    lines.append(fixes.get(category, (
        "```python\n# Apply defensive parameterization and strict input validation:\ndef sanitize_and_process(data):\n    # Validate data schema before processing\n    return clean_data\n```"
    )))

    # If an automated snippet rewrite is available from auto_rewriter, attach it
    if evidence:
        rewritten = try_auto_rewrite(title, evidence)
        if rewritten and rewritten != evidence:
            lines.append("\n**Automated In-Place Patch for Your Code:**\n")
            lines.append(f"```python\n{rewritten}\n```\n")

    return "\n".join(lines)


def _build_decision_response(finding: dict, category: str) -> str:
    title = finding.get("title") or CATEGORY_TITLES.get(category, "Finding Assessment")
    severity = (finding.get("severity") or "HIGH").upper()
    cwe = finding.get("cwe") or "CWE-Security"

    lines = [
        f"### ⚖️ Deployment & Risk Governance Decision: **{title}**\n",
        f"**Risk Severity Rating:** `{severity}` | **Vulnerability Class:** `{cwe}`\n",
        "---",
        "#### Release Pipeline Gate Status:"
    ]

    if severity in ("CRITICAL", "HIGH"):
        lines.append(
            "> [!CAUTION]\n"
            "> **VERDICT: DO NOT DEPLOY (BLOCK build).** This is a high-risk security flaw that allows attackers "
            "to compromise server assets, access unauthorized data, or tamper with customer credentials. "
            "It must be resolved before this release passes into production."
        )
        lines.append("\n**Required Remediation SLA & Policy:**")
        lines.append("- **Resolution Window:** Immediate blocker (Fix within 24-48 hours).")
        lines.append("- **Verification:** Must be re-tested by CYVERION Module 2 scanner with 0 findings.")
        lines.append("- **Exception Policy:** If an emergency bypass is required by business stakeholders, a formal Risk Acceptance form signed by the CISO and compensating WAF rules must be in place.")
    elif severity == "MEDIUM":
        lines.append(
            "> [!WARNING]\n"
            "> **VERDICT: CONDITIONAL APPROVAL WITH 14-DAY SLA.** The application may proceed to deployment "
            "provided a tracking ticket is logged in your backlog and compensating controls are active."
        )
        lines.append("\n**Required Remediation SLA & Policy:**")
        lines.append("- **Resolution Window:** 14 calendar days.")
        lines.append("- **Verification:** Verify the affected route is protected behind authenticated session filters.")
    else:
        lines.append(
            "> [!NOTE]\n"
            "> **VERDICT: APPROVE DEPLOYMENT.** Low-risk or informational finding. "
            "Address during normal development refactoring cycles."
        )

    return "\n".join(lines)


def _build_pasted_code_analysis(finding: dict, prompt: str) -> str:
    """Analyze a pasted code snippet with the trained ML model + rule engine."""
    prediction, confidence = classify_snippet(prompt)
    rule_findings = analyze_security_rules(prompt)

    lines = [
        "### 🧠 AI Source-Code Diagnostics\n",
    ]

    if prediction:
        cat_title = CATEGORY_TITLES.get(prediction, prediction)
        conf_str = f"{confidence:.1f}%" if confidence else "High"
        badge = "🔴 VULNERABLE" if prediction != "secure_code" else "🟢 SECURE"
        lines.append(f"**ML Classification Result:** {badge} `{cat_title}`\n")
        lines.append(f"**Model Confidence Score:** `{conf_str}`\n")

    if rule_findings:
        lines.append(f"\n**Security Pattern Engine Matches ({len(rule_findings)} issue(s) detected):**\n")
        for rf in rule_findings:
            lines.append(f"- **{rf.get('type')}** (Line {rf.get('line', 1)}): {rf.get('message')}")
            if rf.get("suggested_fix"):
                lines.append(f"  - **Recommended Rewrite:**\n    ```\n    {rf['suggested_fix']}\n    ```")
    else:
        # Fall back to rewriting the original finding code or general advice
        orig_code = ""
        if isinstance(finding.get("evidence"), dict):
            orig_code = finding["evidence"].get("code_snippet") or ""
        tailored = try_auto_rewrite(finding.get("title", ""), orig_code) if orig_code else None

        if prediction and prediction != "secure_code":
            lines.append(
                f"The AI model identified patterns characteristic of **{CATEGORY_TITLES.get(prediction, prediction)}** "
                f"in your code. Follow the remediation guidance below to secure it:"
            )
            lines.append(_build_fix_response(finding, prediction))
        elif tailored:
            lines.append("Here is the secure tailored rewrite for your original flagged line:")
            lines.append(f"```python\n{tailored}\n```")
        else:
            lines.append("No common vulnerable sink was matched directly in the pasted snippet.")
            lines.append("Ensure that all external data passed into this snippet is validated and sanitized upstream.")

    return "\n".join(lines)


# ==============================================================================
# Main Public Interface
# ==============================================================================

def generate_offline_ai_response(finding: dict, prompt: str, history: Optional[list] = None) -> str:
    """Generate a rich, autonomous CYVERION Security AI response without any cloud API key."""
    try:
        try:
            from ml.engine.model_interface import REGISTRY
            from ml.rag.security_rag import SECURITY_RAG
        except ImportError:
            from backend.ml.engine.model_interface import REGISTRY
            from backend.ml.rag.security_rag import SECURITY_RAG

        model = REGISTRY.get_active_model()
        rag_ctx = SECURITY_RAG.retrieve(
            query=f"{finding.get('title', '')} {prompt}",
            cwe=finding.get("cwe"),
            language=finding.get("language")
        )
        result = model.reason_security_finding(
            finding=finding,
            user_prompt=prompt,
            rag_context=rag_ctx,
            history=history
        )
        return result["text"]
    except Exception as e:
        print(f"[CYVERION AI] Reasoning engine fallback due to: {e}")

    # Fallback to local rule builder
    clean_prompt = (prompt or "").strip()
    p_lower = clean_prompt.lower()
    category = _detect_category(finding, clean_prompt)

    if looks_like_code(clean_prompt):
        body = _build_pasted_code_analysis(finding, clean_prompt)
    elif any(k in p_lower for k in ["explain", "simple", "what is", "meaning", "how does", "understand", "threat vector", "risk profile"]):
        body = _build_explain_response(finding, category)
    elif any(k in p_lower for k in ["fix", "suggest", "patch", "remediation", "solve", "code", "rewrite", "how to secure"]):
        body = _build_fix_response(finding, category)
    elif any(k in p_lower for k in ["approve", "reject", "decision", "deploy", "release", "risk", "gate", "ciso"]):
        body = _build_decision_response(finding, category)
    else:
        body = _build_explain_response(finding, category)
        body += "\n\n---\n"
        body += _build_fix_response(finding, category)

    header = "> ⚡ **CYVERION Security AI Engine** · Fully Autonomous Security Reasoner\n\n"
    return header + body


def analyze_pasted_code(finding: dict, prompt: str) -> str:
    """Legacy helper preserved for backward compatibility."""
    return generate_offline_ai_response(finding, prompt)

