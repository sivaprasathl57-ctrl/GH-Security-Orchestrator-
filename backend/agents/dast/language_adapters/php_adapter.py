"""
CYVERION 2.0 — PHP Security Adapter
Covers modern and legacy PHP applications, Laravel, and Symfony patterns.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class PhpAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("PHP", {".php", ".phtml", ".php5", ".php7", ".php8"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Check PHP tags and balanced braces
        stack = []
        for i, char in enumerate(content):
            if char == '{':
                stack.append('{')
            elif char == '}':
                if not stack:
                    return False, f"Unexpected closing brace '}}' in PHP source at position {i}"
                stack.pop()
        if stack:
            return False, "Unbalanced opening brace '{' in PHP source"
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
            # SQL Injection via mysqli_query with $_GET / $_POST
            (
                r'(?i)(mysqli_query|mysql_query|\$pdo->query)\s*\([^)]*\$_(GET|POST|REQUEST)',
                "SQL Injection via Unsanitized Superglobals",
                "CWE-89",
                "CRITICAL",
                0.98,
                "Direct concatenation of $_GET or $_POST parameters into raw SQL query execution.",
                "Executing SQL statements without prepared statement bindings.",
                "Attacker passes SQL injection payload in query string to bypass auth or dump database.",
                "Total database compromise and data exfiltration.",
                "Use PDO prepared statements with parameter markers: $stmt = $pdo->prepare('SELECT * FROM tbl WHERE id = ?'); $stmt->execute([$id]);",
                "Verify PDO::prepare or mysqli_prepare is used with parameterized execution.",
                "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$_GET['id']]);",
                "sqli",
                9.8,
            ),
            # Command Injection via system/exec/passthru/shell_exec
            (
                r'(?i)(system|exec|passthru|shell_exec|popen)\s*\([^)]*\$_(GET|POST|REQUEST)',
                "OS Command Injection in PHP Process Execution",
                "CWE-78",
                "CRITICAL",
                0.98,
                "Direct invocation of system shell with user-controllable input from superglobals.",
                "Executing shell functions with untrusted input without escaping.",
                "Attacker executes arbitrary OS commands using shell metacharacters (; & | `).",
                "Complete web server host compromise.",
                "Avoid shell execution. If necessary, escape arguments with escapeshellarg() or use dedicated PHP libraries.",
                "Verify escapeshellarg() wraps user input or shell functions are replaced with native APIs.",
                "$output = shell_exec('/usr/bin/tool ' . escapeshellarg($_GET['target']));",
                "cmdi",
                9.8,
            ),
            # Insecure Deserialization via unserialize()
            (
                r'(?i)unserialize\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)',
                "Insecure Deserialization via unserialize()",
                "CWE-502",
                "CRITICAL",
                0.97,
                "Calling unserialize() on untrusted user input invokes object magic methods (__wakeup, __destruct) in loaded classes.",
                "Deserializing untrusted data with PHP native object unserialization.",
                "Attacker crafts a POP chain payload executing arbitrary PHP code.",
                "Remote code execution in the PHP engine.",
                "Use JSON encoding (json_decode) for data serialization instead of unserialize().",
                "Verify unserialize is replaced with json_decode($data, true).",
                "$data = json_decode($_POST['data'], true);",
                "deserialization",
                9.8,
            ),
            # Local / Remote File Inclusion in include/require
            (
                r'(?i)(include|require|include_once|require_once)\s*\(?[^)]*\$_(GET|POST|REQUEST)',
                "Local/Remote File Inclusion (LFI/RFI) via Dynamic Include",
                "CWE-98",
                "CRITICAL",
                0.96,
                "Passing untrusted input directly to file inclusion functions allows executing arbitrary PHP files or path traversal.",
                "Dynamic file inclusion without a strict file allow-list.",
                "Attacker passes path traversal sequences (../../etc/passwd) or remote URLs to execute code.",
                "Arbitrary code execution or arbitrary file disclosure.",
                "Use a strict allow-list map of permitted pages rather than passing input directly to include/require.",
                "Verify file parameter is looked up in a whitelist array.",
                "if (isset($allowed_pages[$page])) { include $allowed_pages[$page]; }",
                "path_traversal",
                9.8,
            ),
            # Reflected XSS via echo / print of superglobals
            (
                r'(?i)(echo|print)\s+.*\$_(GET|POST|REQUEST)\b(?!.*htmlspecialchars)',
                "Reflected Cross-Site Scripting (XSS) via Unencoded Superglobal",
                "CWE-79",
                "HIGH",
                0.93,
                "Directly rendering $_GET or $_POST parameters into HTML response without contextual entity encoding.",
                "Missing output encoding on user-controllable input.",
                "Attacker tricks user into clicking a link with an XSS script payload.",
                "Session hijacking, credential theft, and unauthorized actions.",
                "Wrap all rendered dynamic variables in htmlspecialchars($input, ENT_QUOTES, 'UTF-8').",
                "Verify htmlspecialchars with ENT_QUOTES is applied before outputting.",
                "echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');",
                "xss",
                8.2,
            ),
        ]

        for pattern, title, cwe, sev, conf, expl, rc, att, imp, rec, ver, fix, cat, cvss in patterns:
            for idx, line in enumerate(lines, start=1):
                if "[CYVERION-REMEDIATED]" in line:
                    continue
                if re.search(pattern, line):
                    findings.append(
                        LanguageFinding(
                            finding_id=f"PHP-{cat.upper()}-{idx}",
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
                            language="PHP",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
