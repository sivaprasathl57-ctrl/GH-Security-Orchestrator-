import unittest
from fastapi.testclient import TestClient

from backend.main import app
from backend import database
from backend import auth

# Mock database pool on both namespaced and un-namespaced modules to prevent connection hangs during tests
def mock_get_pool():
    raise RuntimeError("Mock DB Offline")

database.get_pool = mock_get_pool
database.get_user_by_id = lambda uid: {"id": uid, "email": "test@example.com", "first_name": "Test", "last_name": "User"}

try:
    import database as local_db
    local_db.get_pool = mock_get_pool
    local_db.get_user_by_id = lambda uid: {"id": uid, "email": "test@example.com", "first_name": "Test", "last_name": "User"}
except ImportError:
    pass


class TestMainEndpoints(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.token = auth.create_access_token({"sub": "42", "email": "test@example.com", "role": "admin"})
        self.headers = {"Authorization": f"Bearer {self.token}"}

    def test_scan_rejects_invalid_url(self):
        # 1. Unauthenticated request rejected with 401
        unauth_response = self.client.post("/api/scan", data={"url": "ftp://example.com"})
        self.assertEqual(unauth_response.status_code, 401)

        # 2. Authenticated request with invalid scheme rejected with 400
        response = self.client.post("/api/scan", data={"url": "ftp://example.com"}, headers=self.headers)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Only http:// and https:// targets are allowed", response.text)

    def test_recon_start_rejects_invalid_target(self):
        response = self.client.post(
            "/api/recon/start",
            data={"target": "invalid_domain", "authorized": "true"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Target hostname is not valid", response.text)

    def test_recon_start_rejects_spaces_in_target(self):
        response = self.client.post(
            "/api/recon/start",
            data={"target": "not valid url", "authorized": "true"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("must not contain spaces", response.text)

    def test_recon_start_rejects_missing_authorization(self):
        response = self.client.post(
            "/api/recon/start",
            data={"target": "example.com"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("You must confirm you own or are explicitly authorized", response.text)

    def test_admin_settings_patch_and_audit_log_post(self):
        # Test settings patch (maintenance_mode update) without Content-Type: application/json
        # This simulates the frontend bug where headers: authHeaders() does not include Content-Type
        import json
        response = self.client.patch(
            "/api/admin/settings",
            content=json.dumps({"maintenance_mode": True}),
            headers={**self.headers, "Content-Type": "text/plain"},
        )
        # Should return 422 because the Content-Type is not application/json
        self.assertEqual(response.status_code, 422)

        # Test settings patch with correct Content-Type: application/json
        response = self.client.patch(
            "/api/admin/settings",
            json={"maintenance_mode": True},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)

        # Verify maintenance status endpoint reflects True
        status_res = self.client.get("/api/maintenance/status")
        self.assertEqual(status_res.status_code, 200)
        self.assertTrue(status_res.json().get("maintenance"))

        # Reset maintenance_mode back to False
        reset_res = self.client.patch(
            "/api/admin/settings",
            json={"maintenance_mode": False},
            headers=self.headers,
        )
        self.assertEqual(reset_res.status_code, 200)

        # Test audit log post
        response = self.client.post(
            "/api/admin/audit/log",
            json={"action": "TEST_ACTION", "detail": {"some": "info"}},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)

    def test_admin_verify_password(self):
        # Test verify-password with valid admin credentials
        valid_res = self.client.post(
            "/api/admin/verify-password",
            json={"password": "1234"},
            headers=self.headers,
        )
        self.assertEqual(valid_res.status_code, 200)
        self.assertTrue(valid_res.json().get("valid"))

        # Test verify-password with invalid password
        invalid_res = self.client.post(
            "/api/admin/verify-password",
            json={"password": "wrong_password_xyz"},
            headers=self.headers,
        )
        self.assertEqual(invalid_res.status_code, 200)
        self.assertFalse(invalid_res.json().get("valid"))

    def test_secret_admin_login_route(self):
        # Retrieve the secret login gateway path
        response = self.client.get("/cyverion/cyverion/admin/cy")
        self.assertEqual(response.status_code, 200)
        self.assertIn("ADMIN MAINTENANCE GATEWAY", response.text)

    def test_save_recon_assessment(self):
        # Mock database helpers on main module namespace
        mock_get_any = lambda jid: {"job_id": jid, "user_id": 42, "target": "example.com", "status": "completed", "report": {}, "created_at": None, "completed_at": None}
        mock_get = lambda jid, uid: {"job_id": jid, "user_id": uid, "target": "example.com", "status": "completed", "report": {}, "created_at": None, "completed_at": None}
        mock_update = lambda jid, assess: None

        import backend.main as main_mod
        orig_get_any = getattr(main_mod, "get_recon_job_any", None)
        orig_get = getattr(main_mod, "get_recon_job", None)
        orig_update = getattr(main_mod, "update_recon_assessment", None)

        main_mod.get_recon_job_any = mock_get_any
        main_mod.get_recon_job = mock_get
        main_mod.update_recon_assessment = mock_update

        try:
            assessment_payload = {
                "likelihood": 3,
                "impact": 4,
                "notes": "Custom analyst assessment test notes",
                "stride_scenarios": [],
                "status": "Approved",
                "override_score": True,
                "custom_score": 85,
                "override_justification": "Mitigating factors analyzed."
            }

            response = self.client.post(
                "/api/recon/report/test_job_id_123/assess",
                json=assessment_payload,
                headers=self.headers,
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["success"], True)
        finally:
            if orig_get_any: main_mod.get_recon_job_any = orig_get_any
            if orig_get: main_mod.get_recon_job = orig_get
            if orig_update: main_mod.update_recon_assessment = orig_update

    def test_apply_fix_to_file(self):
        import tempfile
        import os
        from backend.main import apply_fix_to_file
        
        with tempfile.NamedTemporaryFile("w+", delete=False) as tmp:
            tmp.write("line 1\n    line 2 raw\nline 3\n")
            tmp_path = tmp.name
            
        try:
            success = apply_fix_to_file(tmp_path, 2, "line 2 patched")
            self.assertTrue(success)
            
            with open(tmp_path, "r") as f:
                content = f.read()
                
            self.assertEqual(content, "line 1\n    line 2 patched\nline 3\n")
        finally:
            os.remove(tmp_path)

    def test_module2_fix_endpoint(self):
        import backend.main as main_mod
        import tempfile
        import shutil
        import os
        
        job_id = "test_m2_fix_job"
        test_dir = os.path.join(main_mod.BASE_TMP, f"m2_{job_id}")
        os.makedirs(test_dir, exist_ok=True)
        
        test_file = "app.py"
        test_file_path = os.path.join(test_dir, test_file)
        with open(test_file_path, "w") as f:
            f.write("query = f'SELECT * FROM users WHERE id={user_id}'\n")
            
        main_mod.MODULE2_JOBS[job_id] = {
            "id": job_id,
            "user_id": 42,
            "status": "completed",
            "has_uploaded_code": True,
            "agents": ["sqli"],
            "report": {
                "findings": [
                    {
                        "finding_type": "source_code",
                        "file_path": test_file,
                        "line": 1,
                        "title": "SQL Injection",
                        "suggested_fix": "query = 'SELECT * FROM users WHERE id=%s'"
                    }
                ],
                "executive_summary": {
                    "risk_score": 50,
                    "risk_rating": "Needs Attention",
                    "total_findings": 1,
                    "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                    "findings_by_agent": {"sqli": 1},
                    "agents_run": ["sqli"]
                }
            }
        }
        
        orig_update = main_mod.update_module2_job
        main_mod.update_module2_job = lambda *args, **kwargs: None
        
        try:
            payload = {
                "job_id": job_id,
                "file_path": test_file,
                "line": 1,
                "suggested_fix": "query = 'SELECT * FROM users WHERE id=%s'"
            }
            response = self.client.post(
                "/api/module2/fix",
                json=payload,
                headers=self.headers
            )
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])
            self.assertTrue(data["fixed_in_temp"])
            
            with open(test_file_path, "r") as f:
                self.assertEqual(f.read().strip(), "query = 'SELECT * FROM users WHERE id=%s'")
                
            report = data["report"]
            self.assertTrue(report["findings"][0]["is_fixed"])
            self.assertEqual(report["executive_summary"]["risk_score"], 100)
            
        finally:
            main_mod.update_module2_job = orig_update
            if job_id in main_mod.MODULE2_JOBS:
                del main_mod.MODULE2_JOBS[job_id]
            shutil.rmtree(test_dir, ignore_errors=True)

    def test_download_fixed_zip_endpoint(self):
        import backend.main as main_mod
        import os
        import shutil
        import zipfile
        import io
        
        job_id = "test_m2_zip_job"
        test_dir = os.path.join(main_mod.BASE_TMP, f"m2_{job_id}")
        os.makedirs(test_dir, exist_ok=True)
        
        test_file = "app.py"
        with open(os.path.join(test_dir, test_file), "w") as f:
            f.write("print('fixed code')\n")
            
        main_mod.MODULE2_JOBS[job_id] = {
            "id": job_id,
            "user_id": 42,
            "has_uploaded_code": True,
        }
        
        try:
            response = self.client.get(
                f"/api/module2/download_fixed/{job_id}?token={self.token}"
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["content-type"], "application/zip")
            
            zip_bytes = io.BytesIO(response.content)
            with zipfile.ZipFile(zip_bytes) as zf:
                self.assertIn(test_file, zf.namelist())
                self.assertEqual(zf.read(test_file).decode().strip(), "print('fixed code')")
                
        finally:
            if job_id in main_mod.MODULE2_JOBS:
                del main_mod.MODULE2_JOBS[job_id]
            shutil.rmtree(test_dir, ignore_errors=True)

    def test_module2_chat_endpoint(self):
        # 1. Unauthorized request
        response = self.client.post("/api/module2/chat", json={
            "finding": {"title": "Test XSS", "agent": "xss", "severity": "high"},
            "prompt": "Explain this issue in simple terms"
        })
        self.assertEqual(response.status_code, 401)

        # 2. Authorized request - Explain prompt fallback
        response = self.client.post(
            "/api/module2/chat",
            json={
                "finding": {
                    "title": "SQL Injection in Search Form",
                    "agent": "sqli",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "description": "Concat user input directly into query",
                    "recommendation": "Use parameterized queries",
                    "evidence": "SELECT * FROM users WHERE name = "
                },
                "prompt": "Explain this issue in simple terms and its risk profile",
                "history": []
            },
            headers=self.headers
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("response", data)
        self.assertIn("Risk Analysis", data["response"])
        self.assertIn("SQL Injection", data["response"])

        # 3. Authorized request - Secure fix prompt fallback
        response = self.client.post(
            "/api/module2/chat",
            json={
                "finding": {
                    "title": "SQL Injection in Search Form",
                    "agent": "sqli",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "evidence": "SELECT * FROM users WHERE name = "
                },
                "prompt": "Suggest a secure code fix",
                "history": []
            },
            headers=self.headers
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("response", data)
        self.assertIn("cursor.execute", data["response"])

        # 4. Authorized request - Decision prompt fallback
        response = self.client.post(
            "/api/module2/chat",
            json={
                "finding": {
                    "title": "SQL Injection in Search Form",
                    "agent": "sqli",
                    "severity": "high",
                    "cwe": "CWE-89"
                },
                "prompt": "Should I approve or reject this finding?",
                "history": []
            },
            headers=self.headers
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("response", data)
        self.assertIn("BLOCK build", data["response"])


    def test_auth_me_endpoint(self):
        # 1. Unauthenticated request returns 401
        unauth_res = self.client.get("/api/auth/me")
        self.assertEqual(unauth_res.status_code, 401)

        # 2. Authenticated request returns user profile
        auth_res = self.client.get("/api/auth/me", headers=self.headers)
        self.assertEqual(auth_res.status_code, 200)
        data = auth_res.json()
        self.assertTrue(data["authenticated"])
        self.assertEqual(data["user"]["id"], 42)
        self.assertEqual(data["user"]["email"], "test@example.com")
        self.assertEqual(data["user"]["role"], "admin")

    def test_unauthenticated_endpoints_blocked(self):
        # Validate critical endpoints require authentication
        endpoints = [
            ("GET", "/api/recon/report/nonexistent", {}),
            ("GET", "/api/report/nonexistent", {}),
            ("GET", "/api/module2/report/nonexistent", {}),
            ("POST", "/api/module2/fix", {"json": {"job_id": "1", "file_path": "a.py", "line": 1, "suggested_fix": "x"}}),
            ("POST", "/api/module2/fix_all", {"json": {"job_id": "1"}}),
            ("POST", "/api/validate/target", {"data": {"target": "https://example.com"}}),
        ]
        for method, endpoint, kwargs in endpoints:
            if method == "GET":
                res = self.client.get(endpoint)
            else:
                res = self.client.post(endpoint, **kwargs)
            self.assertEqual(res.status_code, 401, f"{endpoint} should require authentication")

    def test_module2_fix_all_endpoint(self):
        import backend.main as main_mod
        import tempfile
        import shutil
        import os

        job_id = "test_m2_fix_all_job"
        test_dir = os.path.join(main_mod.BASE_TMP, f"m2_{job_id}")
        os.makedirs(test_dir, exist_ok=True)

        test_file = "vuln.py"
        test_file_path = os.path.join(test_dir, test_file)
        with open(test_file_path, "w") as f:
            f.write("import os\ncmd = os.system('ls ' + user_input)\n")

        main_mod.MODULE2_JOBS[job_id] = {
            "id": job_id,
            "user_id": 42,
            "status": "completed",
            "has_uploaded_code": True,
            "agents": ["cmdi"],
            "report": {
                "findings": [
                    {
                        "finding_type": "source_code",
                        "file_path": test_file,
                        "line": 2,
                        "title": "OS Command Injection",
                        "suggested_fix": "import subprocess\nsubprocess.run(['ls', user_input], check=True)"
                    }
                ],
                "executive_summary": {
                    "risk_score": 40,
                    "risk_rating": "Critical",
                    "total_findings": 1,
                    "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "findings_by_agent": {"cmdi": 1},
                    "agents_run": ["cmdi"]
                }
            }
        }

        orig_update = main_mod.update_module2_job
        main_mod.update_module2_job = lambda *args, **kwargs: None

        try:
            payload = {"job_id": job_id}
            response = self.client.post(
                "/api/module2/fix_all",
                json=payload,
                headers=self.headers
            )
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertTrue(data["success"])
            self.assertEqual(data["fixed_count"], 1)

            # Check that file content was updated
            with open(test_file_path, "r") as f:
                content = f.read()
                self.assertIn("subprocess.run", content)

            # Check updated report
            report = data["report"]
            self.assertTrue(report["findings"][0]["is_fixed"])
            self.assertEqual(report["executive_summary"]["risk_score"], 100)
        finally:
            main_mod.update_module2_job = orig_update
            if job_id in main_mod.MODULE2_JOBS:
                del main_mod.MODULE2_JOBS[job_id]
            shutil.rmtree(test_dir, ignore_errors=True)

    def test_module2_model_status_endpoint(self):
        response = self.client.get("/api/module2/model_status")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "success")
        self.assertTrue(data["model"]["offline_ready"])
        self.assertTrue(data["model"]["no_api_key_required"])
        self.assertIn("sql_injection", data["model"]["classes"])

    def test_suspended_user_login_blocked(self):
        from backend import main as main_mod
        orig_login = main_mod.login_user
        try:
            main_mod.login_user = lambda e, p: {
                "id": 101,
                "email": e,
                "first_name": "Suspended",
                "last_name": "User",
                "role": "student",
                "account_status": "Suspended"
            }
            res = self.client.post("/api/auth/login", data={"email": "suspended@test.com", "password": "Password123!"})
            self.assertEqual(res.status_code, 403)
            self.assertIn("Suspended", res.text)
        finally:
            main_mod.login_user = orig_login

    def test_reactivation_request_and_admin_flow(self):
        # 1. Validation check
        res_invalid = self.client.post("/api/auth/reactivate-request", json={"email": "notanemail", "reason": ""})
        self.assertEqual(res_invalid.status_code, 400)

        # 2. Admin reactivation endpoints require admin auth
        res_unauth = self.client.get("/api/admin/reactivation-requests")
        self.assertEqual(res_unauth.status_code, 401)

        res_auth = self.client.get("/api/admin/reactivation-requests", headers=self.headers)
        self.assertEqual(res_auth.status_code, 200)
        self.assertIn("requests", res_auth.json())


if __name__ == "__main__":
    unittest.main()


