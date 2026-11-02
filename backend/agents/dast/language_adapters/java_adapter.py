"""
CYVERION 2.0 — Java Security Adapter
Covers Java, Spring Boot, Servlet, and Enterprise Java patterns.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class JavaAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("Java", {".java"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Structural check for balanced braces and class declaration
        stack = []
        for i, char in enumerate(content):
            if char == '{':
                stack.append('{')
            elif char == '}':
                if not stack:
                    return False, f"Unexpected closing brace '}}' at character position {i}"
                stack.pop()
        if stack:
            return False, "Unbalanced opening brace '{' in Java source"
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
            # SQL Injection via Statement.executeQuery with concatenation
            (
                r'(?i)(statement|stmt)\.(executeQuery|executeUpdate)\s*\(\s*["\'][^"\']*["\']\s*\+',
                "SQL Injection via String Concatenation in JDBC Statement",
                "CWE-89",
                "CRITICAL",
                0.97,
                "Dynamic SQL string constructed with direct string concatenation (+) executed via Statement instead of PreparedStatement.",
                "Unparameterized JDBC query execution.",
                "Attacker manipulates input to inject SQL operators and subqueries.",
                "Unauthorized database access and data exfiltration.",
                "Use PreparedStatement with positional parameter markers (?): PreparedStatement ps = conn.prepareStatement(...)",
                "Verify PreparedStatement is used with setString/setInt methods.",
                "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\"); ps.setString(1, id);",
                "sqli",
                9.8,
            ),
            # Command Injection via Runtime.getRuntime().exec or ProcessBuilder
            (
                r'(?i)(Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(\s*(?!"[\w\s/]+"\s*\))',
                "Command Injection via Runtime.exec / ProcessBuilder",
                "CWE-78",
                "CRITICAL",
                0.96,
                "Direct invocation of OS commands with unvalidated input parameters.",
                "Unsafe process spawning without parameter validation.",
                "Attacker chains commands via shell operators to gain command execution.",
                "Complete server host compromise.",
                "Avoid command execution; use native Java APIs. If unavoidable, validate against strict allow-lists and pass arguments array.",
                "Verify ProcessBuilder uses explicit String[] arguments array without shell invocation.",
                "ProcessBuilder pb = new ProcessBuilder(\"/usr/bin/tool\", sanitize(arg));",
                "cmdi",
                9.8,
            ),
            # Insecure Deserialization via ObjectInputStream
            (
                r'(?i)new\s+ObjectInputStream\s*\(',
                "Insecure Deserialization via ObjectInputStream",
                "CWE-502",
                "CRITICAL",
                0.95,
                "Reading serialized Java objects from untrusted input streams triggers gadget chains (e.g., Commons Collections, Spring RCE).",
                "Native Java deserialization executes readObject() during byte reconstruction.",
                "Attacker sends crafted ysoserial gadget payload to execute arbitrary code.",
                "Remote code execution in the JVM.",
                "Use safe serialization formats (JSON, Protobuf) or implement an ObjectInputFilter allow-list.",
                "Verify ObjectInputStream implements ObjectInputFilter or is replaced with Jackson/Gson.",
                "ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(\"com.app.model.*;!*\"));",
                "deserialization",
                9.8,
            ),
            # Path Traversal in File constructor
            (
                r'(?i)new\s+File\s*\([^,)]*request\.getParameter',
                "Path Traversal via Unvalidated File Path",
                "CWE-22",
                "HIGH",
                0.93,
                "Instantiating java.io.File with unvalidated request parameters allows directory traversal sequences (../).",
                "Missing path normalization and base directory confinement.",
                "Attacker retrieves sensitive files (/etc/passwd, configuration files).",
                "Unauthorized file disclosure and sensitive data loss.",
                "Resolve canonical path and assert it starts with designated parent directory: file.getCanonicalPath().startsWith(baseDir)",
                "Verify getCanonicalPath() check is enforced.",
                "File file = new File(baseDir, FilenameUtils.getName(input));",
                "path_traversal",
                7.5,
            ),
            # Hardcoded Secrets
            (
                r'(?i)(private|public)?\s*(static\s+final)?\s*String\s+(API_KEY|SECRET|PASSWORD|JWT_KEY)\s*=\s*["\'][A-Za-z0-9_\-\.]{12,}["\']',
                "Hardcoded Secret / API Key in Java Class",
                "CWE-798",
                "HIGH",
                0.95,
                "Cryptographic secrets or administrative credentials stored as static final string literals in Java classes.",
                "Secrets committed to source code.",
                "Decompile bytecode or inspect source repository to extract credentials.",
                "Unauthorized access to services or database.",
                "Load credentials from System.getenv() or Spring application.properties (@Value).",
                "Verify value is retrieved from System.getenv().",
                "String apiKey = System.getenv(\"API_KEY\");",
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
                            finding_id=f"JAVA-{cat.upper()}-{idx}",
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
                            language="Java",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
