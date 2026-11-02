"""
CYVERION 2.0 — C & C++ Security Adapter
Covers memory safety, unsafe legacy C functions, format strings, and buffer overflows.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class CCppAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("C/C++", {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Basic structural brace matching
        stack = []
        for i, char in enumerate(content):
            if char == '{':
                stack.append('{')
            elif char == '}':
                if not stack:
                    return False, f"Unexpected closing brace '}}' in C/C++ source at position {i}"
                stack.pop()
        if stack:
            return False, "Unbalanced opening brace '{' in C/C++ source"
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
            # gets() - inherently unsafe
            (
                r'(?i)\bgets\s*\(',
                "Buffer Overflow via Insecure gets() Function",
                "CWE-242",
                "CRITICAL",
                1.0,
                "gets() reads input from stdin without checking buffer boundaries, causing guaranteed buffer overflows.",
                "Function lacks maximum buffer size parameter.",
                "Attacker supplies input exceeding buffer capacity to overwrite stack return address.",
                "Arbitrary code execution or process crash.",
                "Replace gets() with fgets(buffer, sizeof(buffer), stdin).",
                "Verify gets() is removed and fgets() with explicit buffer size is used.",
                "fgets(buffer, sizeof(buffer), stdin);",
                "memory_safety",
                9.8,
            ),
            # strcpy / strcat without bounds checking
            (
                r'(?i)\b(strcpy|strcat)\s*\(',
                "Buffer Overflow via Unbounded String Copy (strcpy/strcat)",
                "CWE-120",
                "HIGH",
                0.95,
                "strcpy and strcat copy bytes until a null terminator without verifying that destination buffer has sufficient capacity.",
                "Lack of bounds checking during memory copying.",
                "Attacker inputs a string larger than destination buffer to overwrite adjacent memory.",
                "Memory corruption, stack smashing, arbitrary code execution.",
                "Use bounded alternatives such as strncpy / strncat or C11 strcpy_s / snprintf.",
                "Verify bounded function with explicit buffer size constraint is used.",
                "strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest) - 1] = '\\0';",
                "memory_safety",
                8.1,
            ),
            # Format String Vulnerability in printf/sprintf
            (
                r'(?i)\b(printf|sprintf|fprintf)\s*\(\s*[a-zA-Z0-9_\->\.]+\s*\)',
                "Format String Vulnerability in printf",
                "CWE-134",
                "CRITICAL",
                0.96,
                "Passing a non-literal user-controlled string as the format argument to printf allows attackers to read or write stack memory using %x, %s, or %n specifiers.",
                "Missing constant format string specifier.",
                "Attacker inputs %x %x %x %n to inspect stack memory or overwrite function pointers.",
                "Arbitrary memory read/write, code execution, information leakage.",
                "Always supply a format specifier literal: printf(\"%s\", user_input);",
                "Verify format string starts with a constant literal.",
                "printf(\"%s\", user_input);",
                "format_string",
                9.8,
            ),
            # Command Injection via system() / popen()
            (
                r'(?i)\b(system|popen)\s*\(\s*(?!"[\w\s/]+"\s*\))',
                "Command Injection via system() / popen()",
                "CWE-78",
                "CRITICAL",
                0.95,
                "system() invokes the OS shell /bin/sh -c with unvalidated dynamic strings.",
                "Shell execution with untrusted parameters.",
                "Attacker injects shell metacharacters (; | & `) to execute arbitrary commands.",
                "Host takeover with privileges of the executable.",
                "Use execve() or posix_spawn() with argument arrays directly without shell invocation.",
                "Verify system() is replaced with execve() or posix_spawn().",
                "execve(\"/bin/tool\", args, envp);",
                "cmdi",
                9.8,
            ),
        ]

        for pattern, title, cwe, sev, conf, expl, rc, att, imp, rec, ver, fix, cat, cvss in patterns:
            for idx, line in enumerate(lines, start=1):
                if "[CYVERION-REMEDIATED]" in line:
                    continue
                if re.search(pattern, line):
                    findings.append(
                        LanguageFinding(
                            finding_id=f"C-{cat.upper()}-{idx}",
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
                            language="C/C++",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
