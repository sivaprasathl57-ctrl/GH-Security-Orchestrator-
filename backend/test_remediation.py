import unittest
import os
import tempfile
import shutil
from fastapi.testclient import TestClient

from backend.main import app, BASE_TMP
from backend.agents.dast import remediation_engine


class TestRemediationEngine(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_fingerprint_stability(self):
        fp1 = remediation_engine.compute_vulnerability_fingerprint(
            "backend/auth.py",
            "SQL_INJECTION",
            "CWE-89",
            "login_user",
            "query = f'SELECT * FROM users WHERE email={email}'"
        )
        # Even with extra whitespace or comment change, fingerprint is stable
        fp2 = remediation_engine.compute_vulnerability_fingerprint(
            "backend\\auth.py",
            "SQL_INJECTION",
            "CWE-89",
            "login_user",
            "  query = f'SELECT * FROM users WHERE email={email}'  # insecure\n"
        )
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)

    def test_project_metadata_analysis(self):
        # Create a mock project structure
        py_file = os.path.join(self.test_dir, "server.py")
        with open(py_file, "w") as f:
            f.write("from fastapi import FastAPI\napp = FastAPI()\n@app.get('/api/users')\ndef users(): return []\n")

        req_file = os.path.join(self.test_dir, "requirements.txt")
        with open(req_file, "w") as f:
            f.write("fastapi==0.100.0\nuvicorn==0.22.0\n")

        meta = remediation_engine.analyze_project_metadata(self.test_dir)
        self.assertIn("Python", meta["languages"])
        self.assertIn("FastAPI", meta["frameworks"])
        self.assertGreaterEqual(meta["dependencies_count"], 2)
        self.assertGreaterEqual(meta["api_endpoints_detected"], 1)
        self.assertGreaterEqual(meta["total_files"], 2)

    def test_verification_pipeline_syntax_and_rule(self):
        # 1. Valid python file with fix
        clean_file = os.path.join(self.test_dir, "clean.py")
        with open(clean_file, "w") as f:
            f.write("def safe_func():\n    return 'safe'\n")

        res_clean = remediation_engine.verify_fix_in_file(clean_file, {"rule_id": "none", "line": 1})
        self.assertTrue(res_clean["verified"])
        self.assertIn(res_clean["status"], ("Resolved", "FIXED"))

        # 2. Syntax error file
        broken_file = os.path.join(self.test_dir, "broken.py")
        with open(broken_file, "w") as f:
            f.write("def broken_syntax(\n")

        res_broken = remediation_engine.verify_fix_in_file(broken_file, {"rule_id": "none", "line": 1})
        self.assertFalse(res_broken["verified"])
        self.assertEqual(res_broken["status"], "NOT_FIXED")

    def test_remediation_history_and_regression_detection(self):
        # Simulate initial scan finding
        fp = "test_fp_hash_12345"
        finding = {
            "fingerprint": fp,
            "id": "VULN-001",
            "type": "SQL_INJECTION",
            "title": "SQL Injection",
            "cwe": "CWE-89",
            "file_path": "db.py",
            "line": 10
        }

        # User fixed it
        remediation_engine.record_remediation_event(
            user_id="user_1",
            project_id="proj_1",
            finding=finding,
            patch_snippet="cursor.execute('SELECT * FROM users WHERE id=%s', (user_id,))",
            verification_result={"verified": True, "status": "FIXED"}
        )

        # Rescan when vulnerability is gone (clean code scanned)
        current_findings = []
        active, historical_fixed = remediation_engine.reconcile_findings_with_history(
            current_findings,
            "proj_1"
        )
        self.assertEqual(len(active), 0)
        self.assertEqual(len(historical_fixed), 1)
        self.assertIn(historical_fixed[0].get("status"), ("Resolved", "FIXED"))

        # Rescan when user reintroduces the vulnerable code
        reintroduced_finding = {
            "fingerprint": fp,
            "id": "VULN-001",
            "type": "SQL_INJECTION",
            "title": "SQL Injection",
            "cwe": "CWE-89",
            "file_path": "db.py",
            "line": 10
        }
        active_reg, historical_fixed_reg = remediation_engine.reconcile_findings_with_history(
            [reintroduced_finding],
            "proj_1"
        )
        self.assertEqual(len(active_reg), 1)
        self.assertTrue(active_reg[0].get("is_regressed"))
        self.assertIn(active_reg[0].get("status"), ("Reopened", "REGRESSED"))




if __name__ == "__main__":
    unittest.main()
