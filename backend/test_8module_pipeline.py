"""
Automated end-to-end tests for CYVERION's 8-Module Security & Delivery Pipeline:
- Module 2: Upload -> Local Storage -> Fix -> Local Files Sync -> Download Fixed ZIP
- Module 3: Unified Report Generation (PDF, Markdown, JSON) for Developer (non-admin) across Module 1 & Module 2
- Modules 5-8: CI/CD (.github/workflows/cyverion-ci.yml) -> Real Build -> Real Test + Security Gate -> Deploy & Release
"""
import io
import os
import shutil
import zipfile
from fastapi.testclient import TestClient

from auth import create_access_token
from main import app, BASE_TMP, MODULE2_JOBS, RECON_JOBS
import delivery_pipeline

client = TestClient(app)

DEV_TOKEN = create_access_token({
    "id": "dev_user_88",
    "name": "Dev Tester",
    "email": "dev88@example.com",
    "role": "developer",
})
DEV_HEADERS = {"Authorization": f"Bearer {DEV_TOKEN}"}


def test_module2_local_files_sync_and_module3_reports():
    vuln_code = (
        "import sqlite3\n\n"
        "def find_user(cur, name):\n"
        "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
        "    return cur.fetchall()\n"
    )
    test_code = (
        "from app import find_user\n\n"
        "def test_syntax_ok():\n"
        "    assert callable(find_user)\n"
    )

    files = [
        ("files", ("demo_app/app.py", vuln_code.encode("utf-8"), "text/x-python")),
        ("files", ("demo_app/test_app.py", test_code.encode("utf-8"), "text/x-python")),
    ]

    resp = client.post(
        "/api/module2/start",
        data={"agents": "sqli", "aggressive": "false", "authorized": "false"},
        files=files,
        headers=DEV_HEADERS,
    )
    assert resp.status_code == 200, resp.text
    job_id = resp.json()["job_id"]
    m2_dir = os.path.join(BASE_TMP, f"m2_{job_id}")

    try:
        # Inject realistic finding including HTML/XSS chars to verify PDF XML escaping
        MODULE2_JOBS[job_id]["report"] = {
            "target": "demo_app",
            "has_uploaded_code": True,
            "executive_summary": {
                "risk_score": 72,
                "risk_rating": "Needs Attention",
                "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0},
                "total_findings": 1,
                "agents_run": ["sqli"],
            },
            "findings": [
                {
                    "id": "FIND-SQLI-1",
                    "finding_id": "FIND-SQLI-1",
                    "finding_type": "source_code",
                    "agent": "sqli",
                    "title": "SQL Injection <script>alert(1)</script>",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "cvss_score": 8.6,
                    "file_path": "demo_app/app.py",
                    "line": 4,
                    "description": "Unsanitized user input in SQL query.",
                    "recommendation": "Use parameterized queries.",
                    "suggested_fix": '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))',
                    "is_fixed": False,
                    "status": "OPEN",
                    "evidence": {"code_snippet": '    cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")'},
                }
            ],
        }

        # Apply Auto-Fix to local storage
        fix_resp = client.post(
            "/api/module2/fix",
            json={
                "job_id": job_id,
                "finding_id": "FIND-SQLI-1",
                "file_path": "demo_app/app.py",
                "line": 4,
                "suggested_fix": '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))',
            },
            headers=DEV_HEADERS,
        )
        assert fix_resp.status_code == 200, fix_resp.text
        assert fix_resp.json()["fixed_in_temp"] is True

        # Verify local_files endpoint returns fixed code for browser IndexedDB sync
        lf_resp = client.get(f"/api/module2/local_files/{job_id}", headers=DEV_HEADERS)
        assert lf_resp.status_code == 200, lf_resp.text
        lf_data = lf_resp.json()
        app_entry = next(f for f in lf_data["files"] if f["path"].endswith("/app.py") or f["path"] == "app.py")
        assert "WHERE name = ?" in app_entry["content"]

        # Verify Download Fixed ZIP works and contains fixed file
        zip_resp = client.get(f"/api/module2/download_fixed/{job_id}", headers=DEV_HEADERS)
        assert zip_resp.status_code == 200, zip_resp.text
        with zipfile.ZipFile(io.BytesIO(zip_resp.content)) as zf:
            names = zf.namelist()
            assert any(n.endswith("/app.py") or n == "app.py" for n in names)
            app_name = next(n for n in names if n.endswith("/app.py") or n == "app.py")
            assert "WHERE name = ?" in zf.read(app_name).decode("utf-8")

        # Module 3: Verify PDF, Markdown, and JSON reports work for non-admin developer
        pdf_resp = client.get(f"/api/reports/{job_id}/pdf?mode=module2", headers=DEV_HEADERS)
        assert pdf_resp.status_code == 200, pdf_resp.text
        assert pdf_resp.headers["content-type"] == "application/pdf"
        assert pdf_resp.content.startswith(b"%PDF")

        md_resp = client.get(f"/api/reports/{job_id}/markdown?mode=module2", headers=DEV_HEADERS)
        assert md_resp.status_code == 200, md_resp.text
        assert "CYVERION SECURITY ASSESSMENT REPORT" in md_resp.text
        assert "demo_app/app.py" in md_resp.text

        json_resp = client.get(f"/api/reports/{job_id}/json?mode=module2", headers=DEV_HEADERS)
        assert json_resp.status_code == 200, json_resp.text
        jdata = json_resp.json()
        assert jdata["module"] == "MODULE-3"
        assert jdata["remediation_summary"]["fixed_count"] == 1

        # Modules 5-8: CI/CD -> Build -> Test -> Deploy
        cicd_resp = client.post(
            f"/api/pipeline/{job_id}/cicd",
            json={"repo_name": "demo-app", "branch": "main"},
            headers=DEV_HEADERS,
        )
        assert cicd_resp.status_code == 200, cicd_resp.text
        cicd_data = cicd_resp.json()
        assert cicd_data["success"] is True
        assert cicd_data["workflow_file"] == ".github/workflows/cyverion-ci.yml"
        assert "compileall" in cicd_data["workflow_yaml"]

        build_resp = client.post(f"/api/pipeline/{job_id}/build", json={}, headers=DEV_HEADERS)
        assert build_resp.status_code == 200, build_resp.text
        build_data = build_resp.json()
        assert build_data["success"] is True
        assert len(build_data["artifacts"]) == 1

        test_resp = client.post(f"/api/pipeline/{job_id}/test", json={}, headers=DEV_HEADERS)
        assert test_resp.status_code == 200, test_resp.text
        test_data = test_resp.json()
        assert test_data["success"] is True
        assert test_data["tests_passed"] >= 1
        assert test_data["security_gate"] == "PASSED"

        deploy_resp = client.post(
            f"/api/pipeline/{job_id}/deploy",
            json={"repo_name": "demo-app", "branch": "main"},
            headers=DEV_HEADERS,
        )
        assert deploy_resp.status_code == 200, deploy_resp.text
        deploy_data = deploy_resp.json()
        assert deploy_data["success"] is True
        assert deploy_data["deploy_url"] == f"/deployed/{job_id}/"

        live_resp = client.get(f"/deployed/{job_id}/")
        assert live_resp.status_code == 200
        assert "LIVE DEPLOYMENT VERIFIED" in live_resp.text

        rel_resp = client.get(f"/api/pipeline/{job_id}/download_release", headers=DEV_HEADERS)
        assert rel_resp.status_code == 200
        assert rel_resp.content[:2] == b"PK"

        status_resp = client.get(f"/api/pipeline/{job_id}/status", headers=DEV_HEADERS)
        assert status_resp.status_code == 200
        assert status_resp.json()["modules"]["8"]["status"] == "completed"
    finally:
        shutil.rmtree(m2_dir, ignore_errors=True)
        shutil.rmtree(os.path.join(delivery_pipeline.BUILDS_ROOT, job_id), ignore_errors=True)
        shutil.rmtree(os.path.join(delivery_pipeline.DEPLOYMENTS_ROOT, job_id), ignore_errors=True)


def test_module3_recon_report_for_developer():
    recon_job_id = "recon_test_88"
    RECON_JOBS[recon_job_id] = {
        "id": recon_job_id,
        "user_id": "dev_user_88",
        "target": "https://example.com",
        "status": "completed",
        "report": {
            "target": {"url": "https://example.com"},
            "executive_summary": {
                "risk_score": 88,
                "risk_rating": "Good",
                "security_headers_grade": "B",
                "email_security_grade": "A",
            },
            "network_scan": {"open_ports": [{"port": 443, "service": "https", "banner": "TLS"}]},
            "findings": [],
        },
    }
    try:
        pdf_resp = client.get(f"/api/reports/{recon_job_id}/pdf?mode=module1", headers=DEV_HEADERS)
        assert pdf_resp.status_code == 200, pdf_resp.text
        assert pdf_resp.content.startswith(b"%PDF")
    finally:
        RECON_JOBS.pop(recon_job_id, None)
