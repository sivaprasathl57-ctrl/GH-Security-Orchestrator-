"""
CYVERION 2.0 — Go Security Adapter
Covers Go (Golang) database, command execution, path traversal, and TLS vulnerabilities.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class GoAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("Go", {".go"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Basic balanced brace matching
        stack = []
        for i, char in enumerate(content):
            if char == '{':
                stack.append('{')
            elif char == '}':
                if not stack:
                    return False, f"Unexpected closing brace '}}' in Go source at position {i}"
                stack.pop()
        if stack:
            return False, "Unbalanced opening brace '{' in Go source"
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
            # SQL Injection via fmt.Sprintf or string concatenation in db.Query / db.Exec
            (
                r'(?i)\b(db\.(Query|QueryRow|Exec))\s*\(\s*(fmt\.Sprintf\([^)]*|"[^"]*"\s*\+)',
                "SQL Injection via Formatted Query Construction in Go",
                "CWE-89",
                "CRITICAL",
                0.97,
                "Dynamic SQL string constructed with fmt.Sprintf or concatenation executed via database/sql without bind variables.",
                "Executing SQL statements without parameterized placeholders ($1 / ?).",
                "Attacker manipulates input parameters to alter SQL semantics.",
                "Database extraction, authentication bypass, data loss.",
                "Use positional parameter markers ($1 for PostgreSQL, ? for MySQL/SQLite): db.Query(\"SELECT * FROM tbl WHERE id = $1\", id)",
                "Verify db.Query / db.Exec passes parameters as additional variadic arguments.",
                "row := db.QueryRow(\"SELECT * FROM users WHERE id = $1\", userId)",
                "sqli",
                9.8,
            ),
            # Command Injection via exec.Command with sh -c / bash -c
            (
                r'(?i)exec\.Command\s*\(\s*["\'](sh|bash|cmd\.exe|powershell)["\'],\s*["\'](-c|/c)["\'],\s*(?!["\'][\w\s/]+["\'])',
                "OS Command Injection in exec.Command Subshell",
                "CWE-78",
                "CRITICAL",
                0.96,
                "exec.Command invokes a shell (/bin/sh -c) with dynamic strings, parsing shell metacharacters.",
                "Invoking shell with user-controlled command string.",
                "Attacker chains commands via ; or | to execute arbitrary binaries.",
                "Complete server host compromise.",
                "Avoid shell invocation. Execute binary directly with slice of arguments: exec.Command(\"binary\", arg1, arg2)",
                "Verify exec.Command directly calls the binary without \"sh -c\".",
                "cmd := exec.Command(\"tool\", arg1, arg2)",
                "cmdi",
                9.8,
            ),
            # Insecure TLS SkipVerify
            (
                r'(?i)InsecureSkipVerify\s*:\s*true',
                "Insecure TLS Certificate Validation Disabled (InsecureSkipVerify: true)",
                "CWE-295",
                "HIGH",
                0.98,
                "Setting InsecureSkipVerify: true disables server certificate validation, allowing Man-in-the-Middle (MitM) attacks.",
                "Disabling TLS trust chain verification.",
                "Attacker on network intercepts and tampers with HTTPS requests.",
                "Interception of authentication credentials and sensitive API payloads.",
                "Remove InsecureSkipVerify: true or set to false; configure custom RootCAs if private PKI is used.",
                "Verify InsecureSkipVerify is false or omitted.",
                "&tls.Config{MinVersion: tls.VersionTLS13}",
                "misconfig",
                7.4,
            ),
            # Path Traversal in os.Open / ioutil.ReadFile / os.ReadFile
            (
                r'(?i)(os\.Open|os\.ReadFile|ioutil\.ReadFile)\s*\(\s*(filepath\.Join\([^)]*r\.(URL|Form|Get)|r\.URL\.Query)',
                "Path Traversal in Go File Reading",
                "CWE-22",
                "HIGH",
                0.93,
                "Opening file with unvalidated path from HTTP request allows directory traversal sequences (../).",
                "Missing base directory containment check after filepath.Clean().",
                "Attacker reads arbitrary configuration files or certificates.",
                "Information exposure and credential disclosure.",
                "Use filepath.Clean and assert strings.HasPrefix(cleanPath, allowedBaseDir).",
                "Verify filepath.Clean and prefix check are present.",
                "cleanPath := filepath.Clean(filepath.Join(baseDir, filepath.Base(input)))",
                "path_traversal",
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
                            finding_id=f"GO-{cat.upper()}-{idx}",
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
                            language="Go",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
