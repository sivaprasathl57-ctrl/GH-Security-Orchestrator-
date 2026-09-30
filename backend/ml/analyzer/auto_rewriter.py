"""
Local, offline auto-rewriter for the four vulnerability types detected by
security_rules.py.

No external AI API is used here. This module parses the exact flagged
line of the developer's own code and mechanically rewrites it, so the
"Suggested Fix" shown to the developer references their real variable
names instead of a generic placeholder ("table", "column", "value").

This is deliberately a deterministic, rule-based rewriter — it is the
"free / no-API-key" alternative to calling a paid LLM, built on top of
the project's own trained model + rule set.
"""
from __future__ import annotations

import re


def _split_top_level_concat(expr: str):
    """Split a Python-ish concatenation expression on '+' signs that are
    NOT inside a string literal. Returns a list of raw tokens (still
    containing their original quotes/whitespace)."""
    tokens = []
    current = ""
    in_quote = None
    i = 0
    while i < len(expr):
        ch = expr[i]
        if in_quote:
            current += ch
            if ch == in_quote and expr[i - 1] != "\\":
                in_quote = None
        elif ch in ("'", '"'):
            in_quote = ch
            current += ch
        elif ch == "+" and not in_quote:
            tokens.append(current.strip())
            current = ""
        else:
            current += ch
        i += 1
    if current.strip():
        tokens.append(current.strip())
    return tokens


def _is_string_literal(token: str) -> bool:
    t = token.strip()
    return len(t) >= 2 and t[0] in ("'", '"') and t[-1] == t[0]


def _literal_value(token: str) -> str:
    t = token.strip()
    return t[1:-1]


def rewrite_sql_injection(code_line: str):
    """Turn `"...SELECT ... " + var` (or .format()/f-string) into a
    parameterized query using the developer's actual variable names.
    Returns None if the line doesn't match a pattern we can safely rewrite."""

    # Case 1: string concatenation, e.g.
    #   query = "SELECT * FROM users WHERE id = " + user_id
    match = re.search(r'=\s*(.+)$', code_line)
    rhs = match.group(1).strip() if match else code_line.strip()

    if "+" in rhs and re.search(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", rhs, re.IGNORECASE):
        tokens = _split_top_level_concat(rhs)
        if len(tokens) >= 2:
            literal_parts = []
            params = []
            for tok in tokens:
                if _is_string_literal(tok):
                    literal_parts.append(_literal_value(tok))
                else:
                    literal_parts.append("%s")
                    params.append(tok)
            if params:
                query_str = "".join(literal_parts)
                params_str = ", ".join(params)
                trailing_comma = "," if len(params) == 1 else ""
                return (
                    f'cursor.execute("{query_str}", ({params_str}{trailing_comma}))'
                    "  # parameterized — values passed separately, never concatenated"
                )

    # Case 2: f-string, e.g.  query = f"SELECT * FROM users WHERE id = {user_id}"
    fstring_match = re.search(r'f(["\'])(.*)\1', code_line)
    if fstring_match:
        quote = fstring_match.group(1)
        body = fstring_match.group(2)
        placeholders = re.findall(r"\{([^{}]+)\}", body)
        if placeholders:
            query_str = re.sub(r"\{[^{}]+\}", "%s", body)
            params_str = ", ".join(p.strip() for p in placeholders)
            trailing_comma = "," if len(placeholders) == 1 else ""
            return (
                f'cursor.execute("{query_str}", ({params_str}{trailing_comma}))'
                "  # parameterized — values passed separately, never f-string interpolated"
            )

    return None


def rewrite_command_injection(code_line: str):
    """Turn os.system("echo " + name) into a safe subprocess.run([...])."""
    match = re.search(r'os\.system\s*\((.+)\)\s*$', code_line.strip())
    if not match:
        return None
    inner = match.group(1).strip()
    tokens = _split_top_level_concat(inner)
    if not tokens:
        return None

    args = []
    for tok in tokens:
        if _is_string_literal(tok):
            for piece in _literal_value(tok).split():
                args.append(f'"{piece}"')
        else:
            args.append(tok)

    if len(args) < 1:
        return None

    args_str = ", ".join(args)
    return (
        f"subprocess.run([{args_str}], shell=False, check=True)"
        "  # explicit arg list, shell=False — no shell string interpolation"
    )


def rewrite_hardcoded_secret(code_line: str):
    """Turn password = "literal" into password = os.environ.get("PASSWORD", "")."""
    match = re.search(
        r'^(\s*)(\w+)\s*=\s*[\'"][^\'"]+[\'"]',
        code_line
    )
    if not match:
        return None
    indent, var_name = match.group(1), match.group(2)
    env_name = re.sub(r'[^A-Za-z0-9]+', '_', var_name).upper()
    return (
        f'{indent}{var_name} = os.environ.get("{env_name}", "")'
        f"  # load from environment instead of hardcoding — set {env_name} in your .env"
    )


def rewrite_path_traversal(code_line: str):
    """Turn open(fname) into a normpath-validated open, keeping the
    developer's real variable name."""
    match = re.search(r'\bopen\s*\(\s*([^,)]+)', code_line)
    if not match:
        return None
    var_name = match.group(1).strip()
    return (
        f"safe_path = os.path.normpath(os.path.join(BASE_DIR, {var_name}))\n"
        "if not safe_path.startswith(BASE_DIR):\n"
        "    raise ValueError(\"Invalid path\")\n"
        "with open(safe_path) as f:\n"
        "    ..."
    )


_REWRITERS = {
    "SQL Injection": rewrite_sql_injection,
    "Possible Unsafe SQL Execution": rewrite_sql_injection,
    "Hardcoded Secret": rewrite_hardcoded_secret,
    "Possible Command Injection": rewrite_command_injection,
    "Possible Path Traversal": rewrite_path_traversal,
}


def try_auto_rewrite(finding_type: str, code_line: str):
    """Return a tailored fix for this exact line, or None if this line
    doesn't match a pattern we know how to safely rewrite (caller should
    fall back to the generic template fix in that case)."""
    rewriter = _REWRITERS.get(finding_type)
    if not rewriter or not code_line:
        return None
    try:
        return rewriter(code_line)
    except Exception:
        return None
