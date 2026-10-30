import re

try:
    from .auto_rewriter import try_auto_rewrite
except ImportError:
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from auto_rewriter import try_auto_rewrite


# --------------------------------------------------
# 1. Detect SQL Injection
# --------------------------------------------------

def detect_sql_injection(source_code):
    """
    Detect SQL injection patterns across Python, JS, PHP, and generic SQL.
    """
    findings = []
    lines = source_code.splitlines()

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line:
            continue

        has_sql_keyword = re.search(
            r"\b(SELECT|INSERT|UPDATE|DELETE)\b",
            clean_line,
            re.IGNORECASE
        )
        is_non_sql_method_call = re.search(
            r"\.\s*(select|insert|update|delete)\s*\(",
            clean_line,
            re.IGNORECASE
        )
        has_concatenation = "+" in clean_line or "${" in clean_line
        has_format_method = ".format(" in clean_line
        has_f_string = re.search(r"""(^|[=\(\[,])\s*f["']""", clean_line)

        if has_sql_keyword and not is_non_sql_method_call and (
            has_concatenation or has_format_method or has_f_string
        ):
            if "# parameterized" in clean_line or "[CYVERION-REMEDIATED]" in clean_line or "# validated" in clean_line:
                continue

            findings.append({
                "type": "SQL Injection",
                "rule": "SQL query string construction",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": (
                    "SQL query may be constructed using dynamic concatenation or string formatting. "
                    "User input may directly alter the query structure."
                ),
                "correction": (
                    "Use parameterized queries or prepared statements. Pass user values separately "
                    "from the SQL command."
                ),
                "suggested_fix": (
                    "cursor.execute(\"SELECT * FROM table WHERE column = %s\", (value,))\n"
                    "  # pass values as parameters, never concatenate or format into query string"
                )
            })

        has_execute_call = re.search(
            r"\b(execute|executemany|queryRawUnsafe)\s*\(",
            clean_line,
            re.IGNORECASE
        )

        if has_execute_call:
            if "# never build" in clean_line or "[CYVERION-REMEDIATED]" in clean_line or "# parameterized" in clean_line or "# validated" in clean_line or "# pass values" in clean_line:
                continue
            if "%" in clean_line and "execute" in clean_line and "(" in clean_line:
                findings.append({
                    "type": "Possible Unsafe SQL Execution",
                    "rule": "Dynamic SQL execution",
                    "severity": "Medium",
                    "line": line_number,
                    "code": clean_line,
                    "message": (
                        "A query is formatted and passed to a database execution function. "
                        "Check whether user-controlled input reaches this query."
                    ),
                    "correction": "Use parameterized queries and pass arguments as a separate tuple or list.",
                    "suggested_fix": (
                        "cursor.execute(query, (param1, param2))\n"
                        "  # never format values into query string before execution"
                    )
                })

    return findings


# --------------------------------------------------
# 2. Detect Cross-Site Scripting (XSS)
# --------------------------------------------------

def detect_xss(source_code):
    """
    Detect client-side and server-side XSS sinks (DOM innerHTML, template safe filter, etc.).
    """
    findings = []
    lines = source_code.splitlines()

    dom_sinks = re.compile(
        r"(\.innerHTML\s*=\s*[^;\n]+|document\.write\s*\(|dangerouslySetInnerHTML\s*=\s*|v-html\s*=|\[innerHTML\]\s*=)",
        re.IGNORECASE
    )
    template_unsafe = re.compile(
        r"({{\s*[^}|]+\|\s*safe\s*}}|{!!\s*[^!]+\s*!!}|<%=\s*raw\b|<%-\s*[^%]+%)",
        re.IGNORECASE
    )
    python_unsafe_markup = re.compile(
        r"\b(Markup|render_template_string)\s*\(\s*(f['\"]|['\"].*?\+|request\.)",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
            continue
        if "DOMPurify" in clean_line or "textContent" in clean_line or "[CYVERION-REMEDIATED]" in clean_line:
            continue

        if dom_sinks.search(clean_line):
            findings.append({
                "type": "Cross-Site Scripting (XSS)",
                "rule": "DOM XSS Sink Detected",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "Raw HTML assignment or execution sink detected without evident sanitization.",
                "correction": "Use textContent/innerText instead of innerHTML, or sanitize with DOMPurify.",
                "suggested_fix": (
                    "element.textContent = userContent;  // use textContent or DOMPurify.sanitize(input)"
                )
            })
        elif template_unsafe.search(clean_line):
            findings.append({
                "type": "Cross-Site Scripting (XSS)",
                "rule": "Unsafe Template Filter",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "Template disables automatic contextual HTML escaping (e.g. '| safe' or '{!! ... !!}').",
                "correction": "Remove the '| safe' filter or ensure content is strictly validated and sanitized before rendering.",
                "suggested_fix": (
                    "{{ user_content }}  <!-- remove '| safe' to let the template engine auto-escape HTML entities -->"
                )
            })
        elif python_unsafe_markup.search(clean_line):
            findings.append({
                "type": "Cross-Site Scripting (XSS)",
                "rule": "Dynamic Markup / Template String",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "Direct concatenation of untrusted data into HTML markup or render_template_string.",
                "correction": "Render templates from separate files and pass variables through contextual auto-escaping context.",
                "suggested_fix": (
                    "return render_template('page.html', name=user_input)  # pass parameters to template context"
                )
            })

    return findings


# --------------------------------------------------
# 3. Detect Hardcoded Secrets
# --------------------------------------------------

def detect_hardcoded_secrets(source_code):
    """
    Detect possible hardcoded passwords, API keys, secrets, and tokens.
    """
    findings = []
    lines = source_code.splitlines()

    secret_pattern = re.compile(
        r"(password|passwd|secret|api_key|apikey|token)"
        r"\s*=\s*['\"][A-Za-z0-9_\-\/+]{8,}['\"]",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
            continue
        if "os.environ" in clean_line or "process.env" in clean_line or "[CYVERION-REMEDIATED]" in clean_line:
            continue

        if secret_pattern.search(clean_line):
            findings.append({
                "type": "Hardcoded Secret",
                "rule": "Hardcoded credential detection",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "A secret, API key, password, or token appears hardcoded in source code.",
                "correction": "Store secrets in environment variables or a vault secrets manager.",
                "suggested_fix": (
                    "import os\napi_key = os.environ[\"API_KEY\"]  # load from environment or secrets vault"
                )
            })

    return findings


# --------------------------------------------------
# 4. Detect Dangerous Command Execution
# --------------------------------------------------

def detect_command_injection(source_code):
    """
    Detect dangerous shell execution and system commands.
    """
    findings = []
    lines = source_code.splitlines()

    command_pattern = re.compile(
        r"\b(os\.system|subprocess\.run|subprocess\.Popen|"
        r"subprocess\.call|child_process\.exec|shell_exec|system|passthru)\s*\(",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
            continue
        if "shell=False" in clean_line or "# validated" in clean_line or "[CYVERION-REMEDIATED]" in clean_line:
            continue

        if command_pattern.search(clean_line):
            findings.append({
                "type": "Possible Command Injection",
                "rule": "Dangerous command execution",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "Command execution function detected. If user input reaches this function, RCE may occur.",
                "correction": "Avoid shell execution. Pass arguments as a list with shell=False.",
                "suggested_fix": (
                    "subprocess.run([\"command\", \"arg1\", \"arg2\"], shell=False, check=True)\n"
                    "  # pass args as a structured list with shell=False"
                )
            })

    return findings


# --------------------------------------------------
# 5. Detect Possible Path Traversal
# --------------------------------------------------

def detect_path_traversal(source_code):
    """
    Detect file operations that may require canonical path validation.
    """
    findings = []
    lines = source_code.splitlines()

    file_pattern = re.compile(
        r"\b(open|remove|unlink|send_from_directory|res\.sendFile)\s*\(",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
            continue
        if "os.path.basename" in clean_line or "[CYVERION-REMEDIATED]" in clean_line or "# validated" in clean_line or "safe_path" in clean_line or "secure_filename" in clean_line:
            continue

        if file_pattern.search(clean_line):
            if any(k in clean_line for k in ["+", "req.", "request.", "params", "args"]):
                findings.append({
                    "type": "Possible Path Traversal",
                    "rule": "File path validation",
                    "severity": "Medium",
                    "line": line_number,
                    "code": clean_line,
                    "message": "A file operation incorporates dynamic parameters without path normalization.",
                    "correction": "Validate paths using canonical boundary checks and sanitize filenames.",
                    "suggested_fix": (
                        "safe_path = os.path.abspath(os.path.join(BASE_DIR, filename))\n"
                        "if not safe_path.startswith(BASE_DIR):\n"
                        "    raise ValueError(\"Path traversal detected\")"
                    )
                })

    return findings


# --------------------------------------------------
# 6. Detect SSRF & Unrestricted File Upload
# --------------------------------------------------

def detect_ssrf_and_upload(source_code):
    findings = []
    lines = source_code.splitlines()

    upload_pattern = re.compile(r"\.save\s*\(\s*(os\.path\.join\([^)]*\.filename|file\.filename)\)", re.IGNORECASE)
    ssrf_pattern = re.compile(r"(requests\.(get|post)|urllib\.request\.urlopen|http\.get)\s*\(\s*(request\.|req\.|user_)", re.IGNORECASE)

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
            continue
        if "secure_filename" in clean_line or "[CYVERION-REMEDIATED]" in clean_line:
            continue

        if upload_pattern.search(clean_line):
            findings.append({
                "type": "SSRF / Unrestricted File Upload",
                "rule": "Insecure File Upload Filename",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "Uploaded file is saved directly using client-supplied filename without sanitation.",
                "correction": "Use werkzeug.utils.secure_filename and validate file extension against an allowlist.",
                "suggested_fix": (
                    "filename = secure_filename(file.filename)\n"
                    "file.save(os.path.join(UPLOAD_DIR, filename))"
                )
            })
        elif ssrf_pattern.search(clean_line):
            findings.append({
                "type": "SSRF / Unrestricted File Upload",
                "rule": "Unvalidated Outbound Request",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "Outbound HTTP request initiated using client-supplied destination URL.",
                "correction": "Validate destination URLs against an allowlist and reject loopback/metadata addresses (169.254.169.254).",
                "suggested_fix": (
                    "parsed = urlparse(target_url)\n"
                    "if parsed.hostname in ALLOWED_DOMAINS:\n"
                    "    requests.get(target_url, timeout=5)"
                )
            })

    return findings


# --------------------------------------------------
# 7. Detect Security Misconfiguration
# --------------------------------------------------

def detect_security_misconfig(source_code):
    findings = []
    lines = source_code.splitlines()

    debug_pattern = re.compile(r"\b(DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)", re.IGNORECASE)
    tls_pattern = re.compile(r"\b(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)", re.IGNORECASE)

    for line_number, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#") or clean_line.startswith("//"):
            continue
        if "[CYVERION-REMEDIATED]" in clean_line:
            continue

        if debug_pattern.search(clean_line):
            findings.append({
                "type": "Security Misconfiguration",
                "rule": "Debug Mode Enabled in Source",
                "severity": "Medium",
                "line": line_number,
                "code": clean_line,
                "message": "Framework debug mode is explicitly enabled, which exposes internal traces in production.",
                "correction": "Disable debug mode in production (DEBUG = False).",
                "suggested_fix": "app.run(debug=False)  # set DEBUG=False for production deployment"
            })
        elif tls_pattern.search(clean_line):
            findings.append({
                "type": "Security Misconfiguration",
                "rule": "Disabled TLS Certificate Verification",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": "TLS certificate verification is disabled, enabling Man-in-the-Middle attacks.",
                "correction": "Enable TLS verification (verify=True).",
                "suggested_fix": "requests.get(url, verify=True)  # ensure TLS verification is enabled"
            })

    return findings


# --------------------------------------------------
# 8. Run All Security Rules
# --------------------------------------------------

def analyze_security_rules(source_code):
    """
    Run the full suite of CYVERION 2.0 security rules.
    """
    findings = []

    findings.extend(detect_sql_injection(source_code))
    findings.extend(detect_xss(source_code))
    findings.extend(detect_hardcoded_secrets(source_code))
    findings.extend(detect_command_injection(source_code))
    findings.extend(detect_path_traversal(source_code))
    findings.extend(detect_ssrf_and_upload(source_code))
    findings.extend(detect_security_misconfig(source_code))

    # Apply local auto-rewriter where applicable
    for finding in findings:
        tailored_fix = try_auto_rewrite(
            finding.get("type", ""),
            finding.get("code", "")
        )
        if tailored_fix:
            finding["suggested_fix"] = tailored_fix
            finding["fix_is_tailored"] = True
        else:
            finding["fix_is_tailored"] = False

    return findings