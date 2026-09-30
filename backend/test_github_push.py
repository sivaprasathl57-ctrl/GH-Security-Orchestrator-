import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from backend.main import app
from backend import database
from backend import auth

# Mock database
database.get_pool = lambda: (_ for _ in ()).throw(RuntimeError("Mock DB Offline"))
database.get_user_by_id = lambda uid: {"id": uid, "email": "sivaprasathl57@gmail.com", "first_name": "Siva Prasath", "last_name": "L"}
database.is_token_revoked_db = lambda token: False

try:
    import database as local_db
    local_db.get_pool = lambda: (_ for _ in ()).throw(RuntimeError("Mock DB Offline"))
    local_db.get_user_by_id = lambda uid: {"id": uid, "email": "sivaprasathl57@gmail.com", "first_name": "Siva Prasath", "last_name": "L"}
    local_db.is_token_revoked_db = lambda token: False
except ImportError:
    pass


class TestGitHubPushEndpoints(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.token = auth.create_access_token({"sub": "42", "email": "sivaprasathl57@gmail.com", "role": "Developer"})
        self.headers = {"Authorization": f"Bearer {self.token}"}

    def test_github_status_requires_auth(self):
        res = self.client.get("/api/github/status")
        self.assertEqual(res.status_code, 401)

    def test_github_status_authenticated(self):
        res = self.client.get("/api/github/status", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data.get("git_available"))
        self.assertIn("branch", data)
        self.assertIn("user_name", data)
        self.assertIn("user_email", data)
        self.assertIn("remote_url", data)

    def test_github_push_requires_auth(self):
        res = self.client.post("/api/github/push", json={"repo_url": "https://github.com/test/repo.git"})
        self.assertEqual(res.status_code, 401)

    def test_github_verify_requires_auth(self):
        res = self.client.post("/api/github/verify", json={"token": "ghp_test"})
        self.assertEqual(res.status_code, 401)

    @patch("backend.main.run_git_cmd")
    def test_github_push_success_flow(self, mock_git):
        def side_effect(*p_args, **kwargs):
            args = p_args[0] if p_args else kwargs.get("args", [])
            cmd = args[0] if args else ""
            if cmd == "--version":
                return 0, "git version 2.55.0", ""
            if cmd == "config":
                return 0, "configured", ""
            if cmd == "remote" and args[1] == "get-url":
                return 0, "https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git", ""
            if cmd == "remote":
                return 0, "", ""
            if cmd == "add":
                return 0, "", ""
            if cmd == "diff":
                return 1, "", ""  # changes exist
            if cmd == "commit":
                return 0, "[main abcdef1] commit message", ""
            if cmd == "branch":
                return 0, "", ""
            if cmd == "push":
                return 0, "To https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git\n * [branch] main -> main", ""
            if cmd == "rev-parse":
                return 0, "92b5da1abcdef1234567890", ""
            return 0, "", ""

        mock_git.side_effect = side_effect

        payload = {
            "name": "Siva Prasath L",
            "email": "sivaprasathl57@gmail.com",
            "repo_url": "https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git",
            "branch": "main",
            "commit_message": "Automated security fixes test",
            "token": "ghp_mocktoken12345"
        }

        res = self.client.post("/api/github/push", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["commit_sha"], "92b5da1abcdef1234567890")
        self.assertIn("https://github.com/sivaprasathl57-ctrl/vapt-ai-platform", data["commit_url"])
        self.assertEqual(data["branch"], "main")

    @patch("backend.main.run_git_cmd")
    def test_github_push_failure_returns_json(self, mock_git):
        def side_effect(*p_args, **kwargs):
            args = p_args[0] if p_args else kwargs.get("args", [])
            cmd = args[0] if args else ""
            if cmd == "--version":
                return 0, "git version 2.55.0", ""
            if cmd == "push":
                return 1, "", "fatal: Authentication failed for 'https://github.com/user/repo.git'"
            return 0, "", ""

        mock_git.side_effect = side_effect

        payload = {
            "name": "Siva Prasath L",
            "email": "sivaprasathl57@gmail.com",
            "repo_url": "https://github.com/sivaprasathl57-ctrl/vapt-ai-platform.git",
            "branch": "main",
            "commit_message": "Test fail",
            "token": ""
        }

        res = self.client.post("/api/github/push", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 400)
        data = res.json()
        self.assertIn("Authentication", data["detail"])


if __name__ == "__main__":
    unittest.main()

