"""
CYVERION 2.0 — JavaScript & TypeScript Security Adapter
Covers Node.js, Express, React, and browser-side JavaScript/TypeScript.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class JavaScriptAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("JavaScript/TypeScript", {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Basic structural bracket/brace/parenthesis matching check
        stack = []
        pairs = {')': '(', '}': '{', ']': '['}
        in_string = None
        escape = False

        for i, char in enumerate(content):
            if in_string:
                if escape:
                    escape = False
                elif char == '\\':
                    escape = True
                elif char == in_string:
                    in_string = None
                continue

            if char in ('"', "'", '`'):
                in_string = char
                continue

            if char in pairs.values():
                stack.append((char, i))
            elif char in pairs:
                if not stack or stack[-1][0] != pairs[char]:
                    return False, f"Mismatched delimiter '{char}' at character position {i}"
                stack.pop()

        if stack:
            unmatched = stack[-1][0]
            return False, f"Unclosed structural delimiter '{unmatched}'"
        return True, None

    def scan_file(
        self,
        rel_path: str,
        content: str,
        category_filter: Optional[str] = None
    ) -> List[LanguageFinding]:
        findings: List[LanguageFinding] = []
        lines = content.splitlines(keepends=True)

        patterns = [
            # DOM XSS
            (
                r'(?i)\.innerHTML\s*=\s*(?!["\'][\w\s<>/]*["\'])',
                "DOM-Based Cross-Site Scripting (XSS) via innerHTML",
                "CWE-79",
                "HIGH",
                0.95,
                "Assigning unsanitized or user-controllable data to element.innerHTML allows executing arbitrary client-side script.",
                "Direct assignment to DOM sinks without HTML encoding or sanitization.",
                "An attacker injects an XSS payload (<img src=x onerror=alert(1)>) via URL parameter to steal session tokens.",
                "Session hijacking, credential theft, and client-side DOM defacement.",
                "Use element.textContent or element.innerText instead of innerHTML, or sanitize with DOMPurify.",
                "Verify innerHTML is replaced by textContent or wrapped in DOMPurify.sanitize().",
                "element.textContent = data;",
                "xss",
                8.2,
            ),
            # Eval / Code injection
            (
                r'(?i)(?<![\w\.])eval\s*\([^)]+\)',
                "Arbitrary Code Execution via eval()",
                "CWE-95",
                "CRITICAL",
                0.98,
                "eval() executes dynamic strings directly in the JavaScript runtime context.",
                "Passing untrusted strings to the JavaScript parser/evaluator.",
                "Attacker executes arbitrary JavaScript code or Node.js process calls.",
                "Complete client or Node.js host compromise.",
                "Refactor to use JSON.parse() or structured logic; avoid dynamic code evaluation.",
                "Verify eval() call is removed.",
                "const data = JSON.parse(str);",
                "cmdi",
                9.8,
            ),
            # Node child_process command injection
            (
                r'(?i)(exec|execSync)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`',
                "OS Command Injection in child_process.exec",
                "CWE-78",
                "CRITICAL",
                0.97,
                "child_process.exec invokes a subshell and dynamically interpolates template variables into the command string.",
                "Unvalidated input interpolated into system shell command.",
                "Attacker appends shell metacharacters (; cat /etc/passwd) to execute arbitrary commands.",
                "Complete server host compromise.",
                "Use child_process.execFile or spawn with argument arrays without invoking a subshell.",
                "Verify child_process.execFile or spawn is used with arguments list.",
                "execFile('program', [arg1, arg2], (err, stdout) => { ... });",
                "cmdi",
                9.8,
            ),
            # Path Traversal in fs
            (
                r'(?i)fs\.(readFile|createReadStream|unlink|writeFile)\s*\(\s*(req\.|params|query|`[^`]*\$\{)',
                "Path Traversal / Arbitrary File Access",
                "CWE-22",
                "HIGH",
                0.92,
                "File system access functions constructed with request parameters without resolving canonical boundaries.",
                "Missing path normalization and base directory restriction.",
                "Attacker supplies ../../etc/passwd to read sensitive server files.",
                "Sensitive data leakage and unauthorized configuration file disclosure.",
                "Use path.resolve and verify path starts with allowed base directory: if (!resolved.startsWith(baseDir)) throw ...",
                "Verify path is canonicalized and restricted within base directory.",
                "const safePath = path.resolve(baseDir, path.basename(fileName));",
                "path_traversal",
                7.5,
            ),
            # SQL Injection in Node
            (
                r'(?i)(query|execute)\s*\(\s*`SELECT[^`]*\$\{[^}]+\}',
                "SQL Injection via Template Literal Concatenation",
                "CWE-89",
                "CRITICAL",
                0.96,
                "Dynamic SQL query built using template string interpolation directly into db.query.",
                "Unparameterized database query execution.",
                "Attacker injects SQL fragments to alter query logic.",
                "Database extraction, authentication bypass, data loss.",
                "Use parameterized query arrays: db.query('SELECT * FROM tbl WHERE id = $1', [id])",
                "Verify query uses positional placeholders ($1 / ?) and parameter array.",
                "db.query('SELECT * FROM users WHERE id = $1', [userId]);",
                "sqli",
                9.8,
            ),
            # Hardcoded API Keys / Secrets
            (
                r'(?i)(apiKey|api_key|secret|jwt_secret)\s*[:=]\s*["\'][A-Za-z0-9_\-\.]{12,}["\']',
                "Hardcoded Secret / JWT Key in Source Code",
                "CWE-798",
                "HIGH",
                0.94,
                "Cryptographic key or API secret hardcoded in client or server JavaScript/TypeScript.",
                "Credentials committed directly to source code.",
                "Extract secret and forge JWT tokens or access third-party services.",
                "Authentication bypass and unauthorized API access.",
                "Load secrets from process.env or secret manager.",
                "Verify secret is loaded from process.env.",
                "const secret = process.env.JWT_SECRET;",
                "secrets",
                7.5,
            ),
        ]

        for pattern, title, cwe, sev, conf, expl, rc, att, imp, rec, ver, fix, cat, cvss in patterns:
            for idx, line in enumerate(lines, start=1):
                if "[CYVERION-REMEDIATED]" in line:
                    continue
                if re.search(pattern, line):
                    findings.append(
                        LanguageFinding(
                            finding_id=f"JS-{cat.upper()}-{idx}",
                            title=title,
                            cwe=cwe,
                            severity=sev,
                            confidence=conf,
                            file_path=rel_path,
                            line_start=idx,
                            line_end=idx,
                            vulnerable_code=line.strip(),
                            technical_explanation=expl,
                            root_cause=rc,
                            attack_scenario=att,
                            security_impact=imp,
                            evidence={"line": idx, "match": line.strip()},
                            recommended_remediation=rec,
                            verification_procedure=ver,
                            status="New",
                            suggested_fix=fix,
                            language="JavaScript/TypeScript",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
