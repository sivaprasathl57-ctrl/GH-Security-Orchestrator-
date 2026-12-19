"""
Tests for structured JSON security logging (security_logs/security.json)
and FastAPI security event integration.
"""
import json
import os
import tempfile
import threading
import unittest
from fastapi.testclient import TestClient

from backend import auth, database, main as main_mod, security_logger

REQUIRED_KEYS = {
    "timestamp",
    "event_type",
    "username",
    "source_ip",
    "endpoint",
    "status",
    "severity",
}


class TestSecurityLoggerUnit(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_file = os.path.join(self.tmpdir.name, "security_logs", "security.json")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_creates_folder_and_structured_json_entry(self):
        entry = security_logger.log_security_event(
            event_type="login_failed",
            username="admin",
            source_ip="127.0.0.1",
            endpoint="/login",
            status="failure",
            severity="medium",
            timestamp="2026-12-17T12:00:00Z",
            log_file=self.log_file,
        )
        self.assertIsNotNone(entry)
        self.assertTrue(os.path.exists(self.log_file))

        with open(self.log_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 1)
        self.assertEqual(
            data[0],
            {
                "timestamp": "2026-12-17T12:00:00Z",
                "event_type": "login_failed",
                "username": "admin",
                "source_ip": "127.0.0.1",
                "endpoint": "/login",
                "status": "failure",
                "severity": "medium",
            },
        )

    def test_concurrent_writes_produce_valid_json(self):
        errors = []

        def worker(idx: int):
            try:
                security_logger.log_security_event(
                    event_type="login_failed",
                    username=f"user_{idx}",
                    source_ip="10.0.0.1",
                    endpoint="/api/auth/login",
                    status="failure",
                    severity="medium",
                    log_file=self.log_file,
                )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(25)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        with open(self.log_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(len(data), 25)
        for item in data:
            self.assertEqual(set(item.keys()), REQUIRED_KEYS)

    def test_recovers_from_corrupted_file_and_filters(self):
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        with open(self.log_file, "w", encoding="utf-8") as fh:
            fh.write("{broken json\n")

        security_logger.log_security_event(
            event_type="login_success",
            username="alice@example.com",
            source_ip="192.168.1.5",
            endpoint="/api/auth/login",
            status="success",
            severity="low",
            log_file=self.log_file,
        )
        security_logger.log_security_event(
            event_type="login_failed",
            username="bob@example.com",
            source_ip="192.168.1.6",
            endpoint="/api/auth/login",
            status="failure",
            severity="medium",
            log_file=self.log_file,
        )

        failed = security_logger.get_security_logs(
            status="failure", severity="medium", log_file=self.log_file
        )
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["username"], "bob@example.com")


class TestSecurityLoggingIntegration(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.test_log_file = os.path.join(self.tmpdir.name, "security_logs", "security.json")
        self.orig_log_file = security_logger.SECURITY_LOG_FILE
        security_logger.SECURITY_LOG_FILE = self.test_log_file
        security_logger.ensure_security_log_file(self.test_log_file)

        try:
            import database as local_db
        except ImportError:
            local_db = None

        self.orig_get_pool = database.get_pool
        self.orig_get_user = database.get_user_by_id
        self.orig_local_get_pool = getattr(local_db, "get_pool", None) if local_db else None
        self.orig_local_get_user = getattr(local_db, "get_user_by_id", None) if local_db else None
        self.local_db = local_db
        self.orig_login_user = main_mod.login_user
        self.orig_get_setting = main_mod.get_setting

        def _mock_user_by_id(uid):
            if str(uid) == "99":
                return {
                    "id": 99,
                    "email": "student@cyverion.local",
                    "first_name": "Student",
                    "last_name": "User",
                    "role": "student",
                    "account_status": "Active",
                }
            return {
                "id": uid,
                "email": "admin@cyverion.local",
                "first_name": "Admin",
                "last_name": "User",
                "role": "admin",
                "account_status": "Active",
            }

        def _mock_pool():
            raise RuntimeError("Mock DB Offline")

        database.get_pool = _mock_pool
        database.get_user_by_id = _mock_user_by_id
        if local_db is not None:
            local_db.get_pool = _mock_pool
            local_db.get_user_by_id = _mock_user_by_id
        main_mod.get_setting = lambda key, default=None: default
        main_mod.LOGIN_ATTEMPTS.clear()

        self.client = TestClient(main_mod.app)
        self.admin_token = auth.create_access_token(
            {"sub": "42", "email": "admin@cyverion.local", "role": "admin"}
        )
        self.student_token = auth.create_access_token(
            {"sub": "99", "email": "student@cyverion.local", "role": "student"}
        )

    def tearDown(self):
        security_logger.SECURITY_LOG_FILE = self.orig_log_file
        database.get_pool = self.orig_get_pool
        database.get_user_by_id = self.orig_get_user
        if self.local_db is not None:
            if self.orig_local_get_pool is not None:
                self.local_db.get_pool = self.orig_local_get_pool
            if self.orig_local_get_user is not None:
                self.local_db.get_user_by_id = self.orig_local_get_user
        main_mod.login_user = self.orig_login_user
        main_mod.get_setting = self.orig_get_setting
        main_mod.LOGIN_ATTEMPTS.clear()
        self.tmpdir.cleanup()

    def _read_logs(self):
        with open(self.test_log_file, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def test_login_failed_and_success_logging(self):
        main_mod.login_user = lambda email, pw: None
        res_fail = self.client.post(
            "/api/auth/login",
            data={"email": "admin", "password": "wrong"},
            headers={"X-Forwarded-For": "127.0.0.1"},
        )
        self.assertEqual(res_fail.status_code, 401)

        main_mod.login_user = lambda email, pw: {
            "id": 1,
            "email": email,
            "role": "admin",
            "account_status": "Active",
        }
        res_ok = self.client.post(
            "/api/auth/login",
            data={"email": "admin", "password": "correct"},
            headers={"X-Forwarded-For": "127.0.0.1"},
        )
        self.assertEqual(res_ok.status_code, 200)

        logs = self._read_logs()
        self.assertEqual(len(logs), 2)

        fail_entry, ok_entry = logs[0], logs[1]
        self.assertEqual(set(fail_entry.keys()), REQUIRED_KEYS)
        self.assertEqual(fail_entry["event_type"], "login_failed")
        self.assertEqual(fail_entry["username"], "admin")
        self.assertEqual(fail_entry["source_ip"], "127.0.0.1")
        self.assertEqual(fail_entry["endpoint"], "/api/auth/login")
        self.assertEqual(fail_entry["status"], "failure")
        self.assertEqual(fail_entry["severity"], "medium")
        self.assertTrue(fail_entry["timestamp"].endswith("Z"))

        self.assertEqual(ok_entry["event_type"], "login_success")
        self.assertEqual(ok_entry["status"], "success")
        self.assertEqual(ok_entry["severity"], "low")

    def test_login_brute_force_locked_logging(self):
        main_mod.get_setting = lambda key, default=None: True if key == "brute_force_protection" else default
        main_mod.login_user = lambda email, pw: None

        for _ in range(5):
            r = self.client.post("/api/auth/login", data={"email": "victim@example.com", "password": "bad"})
            self.assertEqual(r.status_code, 401)

        r_locked = self.client.post("/api/auth/login", data={"email": "victim@example.com", "password": "bad"})
        self.assertEqual(r_locked.status_code, 429)

        logs = self._read_logs()
        self.assertEqual(len(logs), 6)
        self.assertEqual(logs[-1]["event_type"], "login_locked")
        self.assertEqual(logs[-1]["severity"], "high")
        self.assertEqual(logs[-1]["status"], "failure")

    def test_unauthorized_forbidden_and_admin_endpoint(self):
        # 1. Unauthenticated access to admin endpoint -> 401 logged by middleware
        r_unauth = self.client.get("/api/admin/security-logs")
        self.assertEqual(r_unauth.status_code, 401)

        # 2. Non-admin access to admin endpoint -> 403 logged by middleware with user identity
        r_forbidden = self.client.get(
            "/api/admin/security-logs",
            headers={"Authorization": f"Bearer {self.student_token}"},
        )
        self.assertEqual(r_forbidden.status_code, 403)

        # 3. Admin reads security logs -> 200
        r_admin = self.client.get(
            "/api/admin/security-logs",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(r_admin.status_code, 200)
        body = r_admin.json()
        self.assertEqual(body["count"], 2)
        event_types = [entry["event_type"] for entry in body["logs"]]
        self.assertIn("unauthorized_access", event_types)
        self.assertIn("forbidden_access", event_types)

        forbidden_entry = next(e for e in body["logs"] if e["event_type"] == "forbidden_access")
        self.assertEqual(forbidden_entry["username"], "student@cyverion.local")
        self.assertEqual(forbidden_entry["endpoint"], "/api/admin/security-logs")
        self.assertEqual(forbidden_entry["status"], "failure")
        self.assertEqual(forbidden_entry["severity"], "medium")


if __name__ == "__main__":
    unittest.main()
