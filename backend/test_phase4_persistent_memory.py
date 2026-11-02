"""
Automated Test Suite for CYVERION 2.0 — Phase 4: Persistent Memory & Re-Scan Intelligence
Verifies:
- Stable Project Identity Matching
- Fresh Scan vs Re-Scan Reconciliation
- Suppression of Previously Verified Findings
- Reopening of Re-Introduced Vulnerabilities
- Detection of Newly Introduced Vulnerabilities
- 100% Remediation Completion on Fully Fixed Projects
- Mathematical Scoring Consistency
"""
import unittest
from project_memory import PROJECT_MEMORY
from scoring_engine import SCORING_ENGINE
from agents.dast import remediation_engine


class TestPhase4PersistentMemory(unittest.TestCase):

    def setUp(self):
        remediation_engine._REMEDIATION_HISTORY.clear()
        remediation_engine._FALSE_POSITIVES.clear()
        remediation_engine._ACCEPTED_RISKS.clear()
        PROJECT_MEMORY._project_scan_history.clear()
        self.project_id = "PROJ-TEST-P4"

    def test_project_identity_stability(self):
        """Verify that identical relative file structures generate the same stable project identity."""
        map1 = {"app.py": "hash1", "utils/db.py": "hash2"}
        map2 = {"app.py": "hash1_modified", "utils/db.py": "hash2"}
        id1 = PROJECT_MEMORY.compute_project_identity(map1, "MyProject")
        id2 = PROJECT_MEMORY.compute_project_identity(map2, "MyProject")
        self.assertEqual(id1, id2)

    def test_complete_rescan_workflow_fixed_and_reopened(self):
        """
        Executes the exact scenario from Section 4:
        Upload 1: Detect SQLi and XSS.
        Apply Fixes: Mark both resolved.
        Upload 2: Clean code uploaded -> 0 active findings, 100% remediation completion.
        Upload 3: Reintroduce SQLi -> Reopened detected!
        Upload 4: Introduce new CmdI -> New finding detected.
        """
        finding_sqli = {
            "id": "VULN-SQLI-1",
            "file_path": "app.py",
            "title": "SQL Injection",
            "cwe": "CWE-89",
            "severity": "CRITICAL",
            "confidence": 0.96,
            "evidence": {"code_snippet": "cursor.execute(f'SELECT {user}')"},
            "line": 15
        }
        finding_xss = {
            "id": "VULN-XSS-1",
            "file_path": "templates/view.html",
            "title": "Cross-Site Scripting",
            "cwe": "CWE-79",
            "severity": "HIGH",
            "confidence": 0.94,
            "evidence": {"code_snippet": "element.innerHTML = userInput"},
            "line": 42
        }

        # Step 1: Initial Scan
        scan1 = PROJECT_MEMORY.perform_rescan_reconciliation(
            self.project_id,
            [finding_sqli, finding_xss],
            {"app.py": "h1", "templates/view.html": "h2"}
        )
        self.assertEqual(scan1["active_findings_count"], 2)
        self.assertEqual(scan1["resolved_findings_count"], 0)
        self.assertEqual(scan1["remediation_completion_pct"], 0.0)
        # Initial score with 1 critical (25) + 1 high (12) = 63
        self.assertEqual(scan1["current_score"], 63)

        # Step 2: Apply and verify both fixes
        remediation_engine.record_remediation_event(
            user_id="user_1",
            project_id=self.project_id,
            finding=finding_sqli,
            patch_snippet="cursor.execute('SELECT %s', (user,))",
            verification_result={"verified": True, "message": "PASSED"}
        )
        remediation_engine.record_remediation_event(
            user_id="user_1",
            project_id=self.project_id,
            finding=finding_xss,
            patch_snippet="element.textContent = userInput",
            verification_result={"verified": True, "message": "PASSED"}
        )

        # Step 3: Re-upload the fixed project (0 active vulnerabilities)
        scan2 = PROJECT_MEMORY.perform_rescan_reconciliation(
            self.project_id,
            [],  # Scanner found no issues
            {"app.py": "h1_fixed", "templates/view.html": "h2_fixed"}
        )
        self.assertEqual(scan2["active_findings_count"], 0)
        self.assertEqual(scan2["resolved_findings_count"], 2)
        self.assertEqual(scan2["remediation_completion_pct"], 100.0)
        self.assertEqual(scan2["current_score"], 100)

        # Step 4: Re-introduce SQLi (developer broke the fix)
        scan3 = PROJECT_MEMORY.perform_rescan_reconciliation(
            self.project_id,
            [finding_sqli],
            {"app.py": "h1_reintroduced", "templates/view.html": "h2_fixed"}
        )
        self.assertEqual(scan3["active_findings_count"], 1)
        self.assertEqual(scan3["reopened_findings_count"], 1)
        reopened_finding = scan3["active_findings"][0]
        self.assertEqual(reopened_finding["status"], "Reopened")
        self.assertTrue(reopened_finding["is_regressed"])
        # Score drops from 100 to 75 (1 critical active)
        self.assertEqual(scan3["current_score"], 75)

        # Step 5: Introduce a new CmdI finding
        finding_cmdi = {
            "id": "VULN-CMDI-1",
            "file_path": "admin.py",
            "title": "Command Injection",
            "cwe": "CWE-78",
            "severity": "CRITICAL",
            "confidence": 0.98,
            "evidence": {"code_snippet": "os.system(cmd)"},
            "line": 5
        }
        scan4 = PROJECT_MEMORY.perform_rescan_reconciliation(
            self.project_id,
            [finding_sqli, finding_cmdi],
            {"app.py": "h1", "templates/view.html": "h2", "admin.py": "h3"}
        )
        self.assertEqual(scan4["active_findings_count"], 2)
        # Verify CmdI is Confirmed as a newly identified issue
        cmdi_finding = [f for f in scan4["active_findings"] if f["id"] == "VULN-CMDI-1"][0]
        self.assertEqual(cmdi_finding["status"], "Confirmed")
