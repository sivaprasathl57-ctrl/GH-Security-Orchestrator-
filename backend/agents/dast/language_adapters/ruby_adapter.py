"""
CYVERION 2.0 — Ruby & Ruby on Rails Security Adapter
Covers Ruby on Rails ActiveRecord, command execution, Marshal deserialization, and Kernel#open SSRF.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .base import BaseLanguageAdapter, LanguageFinding


class RubyAdapter(BaseLanguageAdapter):

    def __init__(self):
        super().__init__("Ruby", {".rb", ".rake", ".gemspec"})

    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        # Basic check for balanced def/class/module/do with end
        keywords = re.findall(r'\b(def|class|module|do|if|unless|case|begin)\b', content)
        ends = re.findall(r'\bend\b', content)
        if len(keywords) < len(ends):
            return False, f"Mismatched Ruby block structure: {len(ends)} 'end' vs {len(keywords)} opening keywords"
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
            # SQL Injection via string interpolation in ActiveRecord where/find_by_sql
            (
                r'(?i)\.(where|find_by_sql|select|group|order)\s*\(\s*(?:"[^"]*#\{|\'[^\']*#\{)',
                "SQL Injection via String Interpolation in ActiveRecord",
                "CWE-89",
                "CRITICAL",
                0.97,
                "Using Ruby string interpolation (#{}) inside an ActiveRecord query fragment bypasses parameterized sanitization.",
                "Direct string interpolation of untrusted params into SQL statement.",
                "Attacker injects SQL operators to bypass authentication or view records.",
                "Unauthorized data disclosure, complete database compromise.",
                "Use hash or array syntax for parameter binding: Model.where(user: params[:user]) or Model.where('user = ?', params[:user])",
                "Verify query uses placeholder array or hash syntax.",
                "User.where(username: params[:user])",
                "sqli",
                9.8,
            ),
            # Command Injection via system, backticks, or IO.popen
            (
                r'(?i)(system|exec|IO\.popen)\s*\(\s*(?:"[^"]*#\{|\'[^\']*#\{)|`[^`]*#\{',
                "Command Injection in Ruby Shell Execution",
                "CWE-78",
                "CRITICAL",
                0.97,
                "Dynamic string interpolation into system(), exec(), or backticks evaluates shell metacharacters.",
                "Invoking shell command with unescaped interpolation.",
                "Attacker executes arbitrary OS commands using shell metacharacters (; | & `).",
                "Complete server host compromise.",
                "Pass arguments as separate elements without a subshell: system('command', arg1, arg2)",
                "Verify system() receives arguments as separate strings without interpolation.",
                "system('/usr/bin/tool', params[:arg])",
                "cmdi",
                9.8,
            ),
            # Insecure Deserialization via Marshal.load
            (
                r'(?i)Marshal\.load\s*\(',
                "Insecure Deserialization via Marshal.load",
                "CWE-502",
                "CRITICAL",
                0.96,
                "Marshal.load deserializes arbitrary Ruby objects, triggering gadget chains leading to RCE.",
                "Deserializing untrusted byte streams using native Ruby Marshal.",
                "Attacker supplies crafted serialized gadget to execute arbitrary Ruby code.",
                "Remote code execution in Rails application.",
                "Use JSON.parse for serialization instead of Marshal.load.",
                "Verify Marshal.load is replaced with JSON.parse.",
                "data = JSON.parse(payload)",
                "deserialization",
                9.8,
            ),
            # Kernel#open SSRF / Command Execution
            (
                r'(?i)\bopen\s*\(\s*(params\[|user_input|url)',
                "SSRF / Command Injection via Kernel#open",
                "CWE-88",
                "HIGH",
                0.92,
                "In Ruby, Kernel#open executes commands if input begins with a pipe symbol (|) or initiates arbitrary HTTP requests.",
                "Using overloaded Kernel#open instead of dedicated URI or File methods.",
                "Attacker supplies '| rm -rf /' for command execution or internal URL for SSRF.",
                "Remote command execution or internal network reconnaissance.",
                "Use URI.open (from open-uri) with strict scheme validation or File.open for local files.",
                "Verify URI.parse is validated before opening.",
                "URI.parse(safe_url).open",
                "ssrf",
                8.6,
            ),
            # XSS via raw() or .html_safe
            (
                r'(?i)(raw\s*\([^)]*params\[|\.html_safe\b)',
                "Cross-Site Scripting (XSS) via html_safe / raw",
                "CWE-79",
                "HIGH",
                0.94,
                "Calling .html_safe or raw() disables Rails automated output escaping on user data.",
                "Explicitly marking untrusted input as safe for rendering.",
                "Attacker injects script tag in form input to execute XSS in victims' browsers.",
                "Session hijacking and credential theft.",
                "Remove .html_safe / raw() and use sanitize(input, tags: ...) if rich text is required.",
                "Verify .html_safe is removed and sanitize() is used.",
                "sanitize(user_input)",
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
                            finding_id=f"RB-{cat.upper()}-{idx}",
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
                            language="Ruby",
                            category=cat,
                            cvss_score=cvss,
                        )
                    )

        if category_filter:
            findings = [f for f in findings if f.category.lower() == category_filter.lower()]
        return findings
