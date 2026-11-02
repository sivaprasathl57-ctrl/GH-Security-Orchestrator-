"""
CYVERION 2.0 — C# (.NET) Security Adapter
Covers C#, ASP.NET Core, Entity Framework Core, and .NET runtime vulnerabilities.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class CSharpAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("C# / .NET", {".cs"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Basic brace matching
        stack = []
        for i, char in enumerate(content):
            if char == '{':
                stack.append('{')
            elif char == '}':
                if not stack:
                    return False, f"Unexpected closing brace '}}' in C# source at position {i}"
                stack.pop()
        if stack:
            return False, "Unbalanced opening brace '{' in C# source"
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
            # SQL Injection in SqlCommand / FromSqlRaw with string interpolation
            (
                r'(?i)(new\s+SqlCommand|FromSqlRaw|ExecuteSqlRaw)\s*\(\s*(\$["\'][^"\']*\{|(?:"[^"]*"|\'[^\']*\')\s*\+)',
                "SQL Injection via String Concatenation / Interpolation in C#",
                "CWE-89",
                "CRITICAL",
                0.97,
                "Dynamic SQL string constructed via string interpolation ($) or concatenation (+) executed directly in SqlCommand or Entity Framework raw query.",
                "Unparameterized SQL query execution.",
                "Attacker manipulates input to inject SQL syntax and extract database tables.",
                "Database compromise, unauthorized credential extraction.",
                "Use SqlParameter with SqlCommand or FromSqlInterpolated in EF Core: cmd.Parameters.AddWithValue(\"@id\", id)",
                "Verify query uses parameterized placeholders (@param) and SqlParameter.",
                "context.Users.FromSqlInterpolated($\"SELECT * FROM Users WHERE Id = {userId}\")",
                "sqli",
                9.8,
            ),
            # Command Injection via Process.Start
            (
                r'(?i)Process\.Start\s*\(\s*["\'](cmd\.exe|powershell\.exe|/bin/sh)["\'],\s*(?!"[\w\s/]+"\s*\))',
                "Command Injection via Process.Start Shell Invocation",
                "CWE-78",
                "CRITICAL",
                0.96,
                "Process.Start invokes a shell (cmd.exe / powershell.exe) with dynamic string arguments, interpreting metacharacters.",
                "Invoking shell command with unvalidated parameters.",
                "Attacker appends command chaining characters (& |) to execute arbitrary commands.",
                "Complete server host compromise.",
                "Set ProcessStartInfo.UseShellExecute = false and specify arguments through ArgumentList.",
                "Verify UseShellExecute is false and ArgumentList is used.",
                "var psi = new ProcessStartInfo(\"tool.exe\") { UseShellExecute = false }; psi.ArgumentList.Add(arg);",
                "cmdi",
                9.8,
            ),
            # Insecure Deserialization via BinaryFormatter
            (
                r'(?i)new\s+BinaryFormatter\(\)\.Deserialize',
                "Insecure Deserialization via BinaryFormatter",
                "CWE-502",
                "CRITICAL",
                0.99,
                "BinaryFormatter is inherently dangerous and cannot be made secure. Deserializing untrusted data leads to remote code execution.",
                "Use of obsolete and insecure .NET BinaryFormatter.",
                "Attacker submits serialized gadget payload (ysoserial.net) to execute arbitrary code in CLR.",
                "Complete machine takeover.",
                "Migrate away from BinaryFormatter to System.Text.Json (JsonSerializer) or XmlSerializer.",
                "Verify BinaryFormatter is replaced with JsonSerializer.Deserialize.",
                "var data = JsonSerializer.Deserialize<MyModel>(jsonString);",
                "deserialization",
                9.8,
            ),
            # Path Traversal in File.ReadAllText / FileStream
            (
                r'(?i)File\.(ReadAllText|ReadAllBytes|OpenRead)\s*\(\s*(Path\.Combine\([^)]*Request|Request\.(Query|Form))',
                "Path Traversal in .NET File Reading",
                "CWE-22",
                "HIGH",
                0.93,
                "Reading files using unvalidated request path parameters allows directory traversal sequences (../).",
                "Path.Combine does not restrict traversal if subpath contains ../ or absolute path.",
                "Attacker accesses system configuration files (web.config, appsettings.json).",
                "Unauthorized file disclosure and sensitive data loss.",
                "Resolve canonical path via Path.GetFullPath and verify it starts with base directory: Path.GetFullPath(path).StartsWith(baseDir)",
                "Verify Path.GetFullPath check is enforced.",
                "string safePath = Path.Combine(baseDir, Path.GetFileName(userInput));",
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
                            finding_id=f"CS-{cat.upper()}-{idx}",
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
                            language="C# / .NET",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
