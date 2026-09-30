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
    Detect basic SQL injection patterns.

    This is a simple rule-based detector for the
    project prototype. Manual verification is required.
    """

    findings = []

    lines = source_code.splitlines()

    for line_number, line in enumerate(lines, start=1):

        clean_line = line.strip()

        if not clean_line:
            continue

        # Detect SQL keywords (but not method calls like .insert(/.update(/
        # .delete( on lists, dicts, widgets, etc., which are NOT SQL and were
        # previously a common false positive)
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

        # Detect string concatenation
        has_concatenation = "+" in clean_line

        # Detect .format()
        has_format_method = ".format(" in clean_line

        # Detect f-strings
        has_f_string = re.search(
            r"""(^|[=\(\[,])\s*f["']""",
            clean_line
        )

        # Detect SQL query construction
        if has_sql_keyword and not is_non_sql_method_call and (
            has_concatenation
            or has_format_method
            or has_f_string
        ):

            findings.append({
                "type": "SQL Injection",
                "rule": "SQL query string construction",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": (
                    "SQL query may be constructed using string "
                    "concatenation or string formatting. "
                    "User input may be directly inserted into "
                    "the SQL query."
                ),
                "correction": (
                    "Use parameterized queries or prepared "
                    "statements. Pass user values separately "
                    "from the SQL query."
                ),
                "suggested_fix": (
                    "cursor.execute(\"SELECT * FROM table WHERE column = %s\", (value,))"
                    "  # pass values as parameters, never concatenate/format them into the query string"
                )
            })

        # Detect execute(query)
        has_execute_call = re.search(
            r"\b(execute|executemany)\s*\(",
            clean_line,
            re.IGNORECASE
        )

        if has_execute_call:

            findings.append({
                "type": "Possible Unsafe SQL Execution",
                "rule": "Dynamic SQL execution",
                "severity": "Medium",
                "line": line_number,
                "code": clean_line,
                "message": (
                    "A query is passed to a database execution "
                    "function. Check whether the query contains "
                    "unsafe user-controlled input."
                ),
                "correction": (
                    "Use parameterized queries and pass user "
                    "values separately."
                ),
                "suggested_fix": (
                    "cursor.execute(query, (param1, param2))"
                    "  # never build 'query' via +, .format(), or f-strings with user input"
                )
            })

    return findings


# --------------------------------------------------
# 2. Detect Hardcoded Secrets
# --------------------------------------------------

def detect_hardcoded_secrets(source_code):
    """
    Detect possible hardcoded passwords, API keys,
    secrets, and tokens.
    """

    findings = []

    lines = source_code.splitlines()

    secret_pattern = re.compile(
        r"(password|passwd|secret|api_key|apikey|token)"
        r"\s*=\s*['\"][^'\"]+['\"]",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):

        clean_line = line.strip()

        if secret_pattern.search(clean_line):

            findings.append({
                "type": "Hardcoded Secret",
                "rule": "Hardcoded credential detection",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": (
                    "A possible password, secret, API key, "
                    "or token is hardcoded in the source code."
                ),
                "correction": (
                    "Use environment variables or a secure "
                    "secrets manager. Do not commit credentials "
                    "to source control."
                ),
                "suggested_fix": (
                    "import os\napi_key = os.environ[\"API_KEY\"]"
                    "  # load from environment / secrets manager, never hardcode"
                )
            })

    return findings


# --------------------------------------------------
# 3. Detect Dangerous Command Execution
# --------------------------------------------------

def detect_command_injection(source_code):
    """
    Detect dangerous command execution functions.
    """

    findings = []

    lines = source_code.splitlines()

    command_pattern = re.compile(
        r"\b(os\.system|subprocess\.run|subprocess\.Popen|"
        r"subprocess\.call|eval|exec)\s*\(",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):

        clean_line = line.strip()

        if command_pattern.search(clean_line):

            findings.append({
                "type": "Possible Command Injection",
                "rule": "Dangerous command execution",
                "severity": "High",
                "line": line_number,
                "code": clean_line,
                "message": (
                    "A command execution function was detected. "
                    "If user input reaches this function, command "
                    "injection may be possible."
                ),
                "correction": (
                    "Validate user input. Prefer safe APIs, avoid "
                    "shell execution, and never use eval() or "
                    "exec() with untrusted input."
                ),
                "suggested_fix": (
                    "subprocess.run([\"cmd\", \"arg1\", \"arg2\"], shell=False, check=True)"
                    "  # pass args as a list, shell=False, no eval()/exec() on user input"
                )
            })

    return findings


# --------------------------------------------------
# 4. Detect Possible Path Traversal
# --------------------------------------------------

def detect_path_traversal(source_code):
    """
    Detect file operations that may require path validation.
    """

    findings = []

    lines = source_code.splitlines()

    file_pattern = re.compile(
        r"\b(open|remove|unlink)\s*\(",
        re.IGNORECASE
    )

    for line_number, line in enumerate(lines, start=1):

        clean_line = line.strip()

        if file_pattern.search(clean_line):

            findings.append({
                "type": "Possible Path Traversal",
                "rule": "File path validation",
                "severity": "Medium",
                "line": line_number,
                "code": clean_line,
                "message": (
                    "A file operation was detected. If the file "
                    "path is controlled by a user, path traversal "
                    "may be possible."
                ),
                "correction": (
                    "Validate file paths, reject '..' traversal, "
                    "use an allowlist, and restrict access to the "
                    "intended directory."
                ),
                "suggested_fix": (
                    "safe_path = os.path.normpath(os.path.join(BASE_DIR, filename))\n"
                    "if not safe_path.startswith(BASE_DIR):\n"
                    "    raise ValueError(\"Invalid path\")"
                )
            })

    return findings


# --------------------------------------------------
# 5. Run All Security Rules
# --------------------------------------------------

def analyze_security_rules(source_code):
    """
    Run all security rules.
    """

    findings = []

    findings.extend(
        detect_sql_injection(source_code)
    )

    findings.extend(
        detect_hardcoded_secrets(source_code)
    )

    findings.extend(
        detect_command_injection(source_code)
    )

    findings.extend(
        detect_path_traversal(source_code)
    )

    # Try to replace the generic template suggested_fix with one tailored
    # to the developer's own variable names, using the local (offline,
    # no-API) auto-rewriter. Falls back to the generic template if the
    # line doesn't match a pattern we can safely rewrite.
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