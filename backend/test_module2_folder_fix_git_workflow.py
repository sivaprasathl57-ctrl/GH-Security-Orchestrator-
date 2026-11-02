import os
import shutil
import pytest
from fastapi.testclient import TestClient
from main import app, BASE_TMP, JOB_DIRS, GITHUB_UPLOAD_DIRS, MODULE2_JOBS
from execution_tracer import get_tracer
from auth import create_access_token

client = TestClient(app)

ADMIN_TOKEN = create_access_token({"id": "adm_workflow_01", "name": "Admin Tester", "email": "admin@example.com", "role": "admin"})
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def test_module2_upload_fix_and_git_ready():
    # 1. Create a dummy vulnerable file to upload
    vuln_code = (
        'from flask import Flask, request\n'
        'import sqlite3\n'
        'app = Flask(__name__)\n\n'
        '@app.route("/user")\n'
        'def get_user():\n'
        '    name = request.args.get("name")\n'
        '    query = f"SELECT * FROM users WHERE name = \'{name}\'"\n'
        '    return query\n'
    )

    files = [
        ("files", ("test_app/app.py", vuln_code.encode("utf-8"), "text/x-python"))
    ]

    # 2. Upload to start_module2
    resp = client.post(
        "/api/module2/start",
        data={"agents": "sqli", "aggressive": "false", "authorized": "false"},
        files=files,
        headers=ADMIN_HEADERS
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    job_id = data["job_id"]
    assert job_id

    # 3. Verify files are stored in local storage folder
    expected_root = os.path.join(BASE_TMP, f"m2_{job_id}")
    assert os.path.isdir(expected_root), f"Expected directory {expected_root} was not created"
    staged_file = os.path.join(expected_root, "test_app", "app.py")
    assert os.path.isfile(staged_file), f"Expected uploaded file at {staged_file}"
    assert JOB_DIRS.get(job_id) == expected_root
    assert GITHUB_UPLOAD_DIRS.get(job_id) == expected_root

    # Wait for scan job to populate findings
    job = MODULE2_JOBS.get(job_id)
    assert job is not None
    job["report"] = {
        "findings": [
            {
                "id": "FINDING-SQLI-01",
                "finding_id": "FINDING-SQLI-01",
                "finding_type": "source_code",
                "title": "SQL Injection vulnerability",
                "severity": "high",
                "file_path": "test_app/app.py",
                "line": 8,
                "suggested_fix": '    query = "SELECT * FROM users WHERE name = ?", (name,)',
                "is_fixed": False,
                "status": "OPEN",
                "evidence": {"code_snippet": '    query = f"SELECT * FROM users WHERE name = \'{name}\'"'}
            }
        ],
        "executive_summary": {}
    }

    # 4. Apply fix to the file in local storage via /api/module2/fix
    fix_resp = client.post(
        "/api/module2/fix",
        json={
            "job_id": job_id,
            "finding_id": "FINDING-SQLI-01",
            "file_path": "test_app/app.py",
            "line": 8,
            "suggested_fix": '    query = "SELECT * FROM users WHERE name = ?", (name,)'
        },
        headers=ADMIN_HEADERS
    )
    assert fix_resp.status_code == 200, fix_resp.text
    fix_data = fix_resp.json()
    assert fix_data["success"] is True
    assert fix_data["fixed_in_temp"] is True

    # 5. Verify the file in local storage was actually modified on disk!
    with open(staged_file, "r", encoding="utf-8") as f:
        modified_content = f.read()
    assert "WHERE name = ?" in modified_content, "The file in local storage was not updated with the fix!"
    assert "f\"SELECT * FROM users WHERE name = '{name}'\"" not in modified_content

    # 6. Verify tracing
    tracer = get_tracer(job_id)
    assert tracer is not None
    autofix_events = [ev for ev in tracer.events_buffer if ev.stage == "AUTOFIX"]
    assert len(autofix_events) > 0, "Tracer did not record AUTOFIX events!"
    assert "Applied secure patch" in autofix_events[-1].message

    # 7. Test /api/readme/generate can find the local storage folder and findings
    readme_resp = client.post(
        "/api/readme/generate",
        json={"job_id": job_id},
        headers=ADMIN_HEADERS
    )
    assert readme_resp.status_code == 200, readme_resp.text
    readme_data = readme_resp.json()
    assert readme_data["success"] is True
    assert "README.md" in readme_data["file_path"]

    # Clean up temp folder
    shutil.rmtree(expected_root, ignore_errors=True)


def test_module2_fix_all_workflow():
    code1 = (
        'def handle_login(user_input):\n'
        '    cmd = f"echo {user_input}"\n'
        '    return cmd\n'
    )
    code2 = (
        'def read_profile(filename):\n'
        '    path = "/var/data/" + filename\n'
        '    return open(path).read()\n'
    )

    files = [
        ("files", ("repo/login.py", code1.encode("utf-8"), "text/x-python")),
        ("files", ("repo/profile.py", code2.encode("utf-8"), "text/x-python"))
    ]

    resp = client.post(
        "/api/module2/start",
        data={"agents": "xss,path_traversal", "aggressive": "false", "authorized": "false"},
        files=files,
        headers=ADMIN_HEADERS
    )
    assert resp.status_code == 200, resp.text
    job_id = resp.json()["job_id"]

    expected_root = os.path.join(BASE_TMP, f"m2_{job_id}")
    assert os.path.isdir(expected_root)

    # Populate findings for both files
    job = MODULE2_JOBS.get(job_id)
    job["report"] = {
        "findings": [
            {
                "id": "FINDING-CMD-01",
                "finding_id": "FINDING-CMD-01",
                "finding_type": "source_code",
                "title": "Command Injection",
                "severity": "critical",
                "file_path": "repo/login.py",
                "line": 2,
                "suggested_fix": '    cmd = ["echo", str(user_input)]',
                "is_fixed": False,
                "status": "OPEN",
                "evidence": {"code_snippet": '    cmd = f"echo {user_input}"'}
            },
            {
                "id": "FINDING-PATH-02",
                "finding_id": "FINDING-PATH-02",
                "finding_type": "source_code",
                "title": "Path Traversal",
                "severity": "high",
                "file_path": "repo/profile.py",
                "line": 2,
                "suggested_fix": '    safe_name = os.path.basename(filename)\n    path = os.path.join("/var/data", safe_name)',
                "is_fixed": False,
                "status": "OPEN",
                "evidence": {"code_snippet": '    path = "/var/data/" + filename'}
            }
        ],
        "executive_summary": {}
    }

    # Batch fix all code in local storage
    fix_all_resp = client.post(
        "/api/module2/fix_all",
        json={"job_id": job_id},
        headers=ADMIN_HEADERS
    )
    assert fix_all_resp.status_code == 200, fix_all_resp.text
    fa_data = fix_all_resp.json()
    assert fa_data["success"] is True
    assert fa_data["fixed_count"] == 2

    # Verify both files inside local storage folder were modified on disk
    login_path = os.path.join(expected_root, "repo", "login.py")
    profile_path = os.path.join(expected_root, "repo", "profile.py")

    with open(login_path, "r", encoding="utf-8") as f:
        login_content = f.read()
    assert 'cmd = ["echo", str(user_input)]' in login_content

    with open(profile_path, "r", encoding="utf-8") as f:
        profile_content = f.read()
    assert "safe_name = os.path.basename(filename)" in profile_content

    # Verify tracer recorded batch remediation
    tracer = get_tracer(job_id)
    assert tracer is not None
    autofix_events = [ev for ev in tracer.events_buffer if ev.stage == "AUTOFIX"]
    assert len(autofix_events) > 0
    assert "Successfully auto-remediated 2 vulnerability findings" in autofix_events[-1].message

    # Clean up
    shutil.rmtree(expected_root, ignore_errors=True)


def test_github_publish_staged_folder_remediation_sync():
    """Verify that when the browser exports remediated files to /api/github/upload-project,
    the staged folder on the GitHub push page receives the updated, remediated content."""
    remediated_code = (
        'def handle_login(user_input):\n'
        '    # Auto-fixed by CYVERION\n'
        '    cmd = ["echo", str(user_input)]\n'
        '    return cmd\n'
    )
    files = [
        ("files", ("secured-app/login.py", remediated_code.encode("utf-8"), "text/x-python"))
    ]

    resp = client.post(
        "/api/github/upload-project",
        data={"folder_name": "secured-app"},
        files=files,
        headers=ADMIN_HEADERS
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["success"] is True
    upload_id = data["upload_id"]
    assert upload_id.startswith("gh_upload_")
    assert data["file_count"] >= 1
    assert data["suggested_repo_name"] == "secured-app"

    # Verify the staged directory has the remediated content
    upload_dir = GITHUB_UPLOAD_DIRS.get(upload_id)
    assert upload_dir and os.path.isdir(upload_dir)
    staged_file = os.path.join(upload_dir, "secured-app", "login.py")
    assert os.path.isfile(staged_file)
    with open(staged_file, "r", encoding="utf-8") as f:
        content = f.read()
    assert 'cmd = ["echo", str(user_input)]' in content

    # Cleanup
    shutil.rmtree(upload_dir, ignore_errors=True)


