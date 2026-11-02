"""
Automated Test Suite for CYVERION 2.0 — Phase 2: Core Multi-Language Security Engine
Verifies:
- 10-Language Adapter Registry
- 15 Mandatory Finding Attributes
- Multi-Language Syntax Validation
- 9-Status Finding Lifecycle Transitions
- Evidence-Based Scoring Calculation
"""
import unittest
from agents.dast.language_adapters import GLOBAL_ADAPTER_REGISTRY, LanguageFinding
from agents.dast import code_agent, remediation_engine, module2_orchestrator


class TestPhase2CoreEngine:

    def test_adapter_registry_covers_10_languages(self):
        """Verify adapters exist and match extensions for all 10 languages."""
        test_files = [
            ("app.py", "Python"),
            ("server.js", "JavaScript/TypeScript"),
            ("service.ts", "JavaScript/TypeScript"),
            ("OrderService.java", "Java"),
            ("index.php", "PHP"),
            ("driver.c", "C/C++"),
            ("engine.cpp", "C/C++"),
            ("main.go", "Go"),
            ("app.rb", "Ruby"),
            ("Program.cs", "C# / .NET"),
        ]
        for fname, expected_lang in test_files:
            adapter = GLOBAL_ADAPTER_REGISTRY.get_adapter_for_file(fname)
            assert adapter is not None, f"No adapter found for {fname}"
            assert adapter.language_name == expected_lang or expected_lang in adapter.language_name

    def test_multi_language_vulnerability_detection_and_15_attributes(self):
        """Verify that each language adapter detects vulnerabilities and synthesizes 15 attributes."""
        samples = [
            # Python
            ("vuln.py", "import os\nos.system(user_input)\n"),
            # JavaScript
            ("vuln.js", "document.getElementById('out').innerHTML = location.hash;\n"),
            # Java
            ("vuln.java", "Statement stmt = conn.createStatement();\nstmt.executeQuery(\"SELECT * FROM u WHERE id = \" + id);\n"),
            # PHP
            ("vuln.php", "<?php mysqli_query($conn, \"SELECT * FROM users WHERE name = '\" . $_GET['name'] . \"'\"); ?>\n"),
            # C/C++
            ("vuln.c", "#include <stdio.h>\nvoid f() { char buf[10]; gets(buf); }\n"),
            # Go
            ("vuln.go", "package main\nimport \"os/exec\"\nfunc run(c string) { exec.Command(\"sh\", \"-c\", c).Run() }\n"),
            # Ruby
            ("vuln.rb", "User.where(\"username = '#{params[:user]}'\")\n"),
            # C#
            ("vuln.cs", "var cmd = new SqlCommand(\"SELECT * FROM Users WHERE Name = '\" + input + \"'\", conn);\n"),
        ]

        mandatory_keys = [
            "id", "finding_id", "title", "cwe", "severity", "confidence",
            "file_path", "line", "line_start", "line_end", "code_snippet",
            "technical_explanation", "root_cause", "attack_scenario",
            "security_impact", "evidence", "recommended_remediation",
            "verification_procedure", "status", "fingerprint",
        ]

        for fname, content in samples:
            findings = GLOBAL_ADAPTER_REGISTRY.scan_file(fname, content)
            assert len(findings) > 0, f"Expected finding in {fname}"
            f_dict = findings[0].to_dict()
            for key in mandatory_keys:
                assert key in f_dict, f"Missing key '{key}' in finding for {fname}"
            assert f_dict["status"] in LanguageFinding.LIFECYCLE_STATES
            assert len(f_dict["fingerprint"]) == 64  # SHA-256

    def test_multi_language_syntax_validation(self):
        """Verify that syntax validator detects introduced syntax errors across languages."""
        # Valid vs Invalid Python
        v_py, _ = GLOBAL_ADAPTER_REGISTRY.validate_syntax("test.py", "def valid():\n    return 42\n")
        assert v_py is True
        inv_py, err_py = GLOBAL_ADAPTER_REGISTRY.validate_syntax("test.py", "def broken(\n")
        assert inv_py is False and "SyntaxError" in err_py

        # Valid vs Invalid JS
        v_js, _ = GLOBAL_ADAPTER_REGISTRY.validate_syntax("test.js", "function f() { return { a: 1 }; }")
        assert v_js is True
        inv_js, _ = GLOBAL_ADAPTER_REGISTRY.validate_syntax("test.js", "function f() { return { a: 1 ; }")
        assert inv_js is False

        # Valid vs Invalid C/C++
        v_c, _ = GLOBAL_ADAPTER_REGISTRY.validate_syntax("test.c", "int main() { return 0; }")
        assert v_c is True
        inv_c, _ = GLOBAL_ADAPTER_REGISTRY.validate_syntax("test.c", "int main() { return 0; ")
        assert inv_c is False

    def test_standard_9_lifecycle_transitions(self):
        """Verify the 9 lifecycle states: New, Confirmed, False Positive, Accepted Risk, Resolved, Reopened."""
        remediation_engine._REMEDIATION_HISTORY.clear()
        remediation_engine._FALSE_POSITIVES.clear()
        remediation_engine._ACCEPTED_RISKS.clear()

        raw_findings = [{
            "id": "VULN-001",
            "file_path": "app.py",
            "title": "SQL Injection",
            "cwe": "CWE-89",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "evidence": {"code_snippet": "cursor.execute(f'SELECT {user}')"},
            "line": 10
        }]

        # 1. First scan -> Confirmed (confidence >= 0.90)
        active, fixed = remediation_engine.reconcile_findings_with_history(raw_findings, "proj_1")
        assert len(active) == 1
        assert active[0]["status"] == "Confirmed"
        fp = active[0]["fingerprint"]

        # 2. Mark as False Positive
        remediation_engine.mark_finding_false_positive(fp, "Test FP suppression")
        active_fp, _ = remediation_engine.reconcile_findings_with_history(raw_findings, "proj_1")
        assert len(active_fp) == 0  # Suppressed

        remediation_engine._FALSE_POSITIVES.clear()

        # 3. Mark as Accepted Risk
        remediation_engine.mark_finding_accepted_risk(fp, "Business accepted risk", "security_lead")
        active_ar, _ = remediation_engine.reconcile_findings_with_history(raw_findings, "proj_1")
        assert len(active_ar) == 1
        assert active_ar[0]["status"] == "Accepted Risk"

        remediation_engine._ACCEPTED_RISKS.clear()

        # 4. Resolve finding via verified remediation event
        remediation_engine.record_remediation_event(
            user_id="user_1",
            project_id="proj_1",
            finding=raw_findings[0],
            patch_snippet="cursor.execute('SELECT %s', (user,))",
            verification_result={"verified": True, "message": "PASSED"}
        )

        # 5. Rescan where finding is fixed and absent from code -> historical_fixed contains Resolved
        active_res, fixed_res = remediation_engine.reconcile_findings_with_history([], "proj_1")
        assert len(active_res) == 0
        assert len(fixed_res) == 1
        assert fixed_res[0]["status"] == "Resolved"

        # 6. Reintroduced vulnerability -> Reopened status
        active_reopened, _ = remediation_engine.reconcile_findings_with_history(raw_findings, "proj_1")
        assert len(active_reopened) == 1
        assert active_reopened[0]["status"] == "Reopened"
        assert active_reopened[0]["is_regressed"] is True

    def test_executive_summary_evidence_scoring(self):
        """Verify that executive summary correctly calculates initial score, current score, and remediation %."""
        findings = [
            {"severity": "CRITICAL", "status": "Confirmed", "is_fixed": False},
            {"severity": "HIGH", "status": "Confirmed", "is_fixed": False},
            {"severity": "HIGH", "status": "Resolved", "is_fixed": True},
        ]
        historical_fixed = [
            {"severity": "HIGH", "status": "Resolved", "is_fixed": True}
        ]

        summary = module2_orchestrator._build_executive_summary(findings, ["sqli", "xss"], historical_fixed)
        
        # Initial score has 1 critical (25) + 2 high (2*12=24) = 49 deduction -> 51
        assert summary["initial_security_score"] == 51
        # Current score has 1 active critical (25) + 1 active high (12) = 37 deduction -> 63
        assert summary["current_security_score"] == 63
        assert summary["active_findings"] == 2
        assert summary["resolved_count"] == 2
        # Remediation % = 2 resolved / 4 total = 50.0%
        assert summary["remediation_completion_pct"] == 50.0
