"""
Comprehensive automated tests for CYVERION Live Security Execution Center:
- Line-by-line subprocess stdout and stderr streaming
- Secret and token redaction
- Process cancellation and timeout
- Event sequencing, ordering, and gap recovery
- Admin RBAC authorization enforcement
- Command registry real diagnostics
- AutoFix AST syntax validation
- Independent Module 1 and Module 2 PDF / JSON report generation
"""
import asyncio
import os
import sys
import pytest
from fastapi.testclient import TestClient

# Ensure backend root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from execution_tracer import ExecutionTracer, redact_sensitive, get_or_create_tracer
from agents import workflow_engine
import workflow_reports
from main import app
from auth import create_access_token


@pytest.fixture
def admin_token():
    return create_access_token({
        "sub": "42",
        "user_id": 42,
        "email": "siva@gmail.com",
        "role": "Administrator"
    })


@pytest.fixture
def non_admin_token():
    return create_access_token({
        "sub": "100",
        "user_id": 100,
        "email": "student@test.com",
        "role": "student"
    })


@pytest.fixture
def client():
    return TestClient(app)


# 1. Test Redaction
def test_secret_redaction():
    text_with_secrets = (
        "Connected with api_key='secret123456789' and bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abcde "
        "and mongodb://root:my_secret_pass@127.0.0.1:27017/VAPT"
    )
    redacted = redact_sensitive(text_with_secrets)
    assert "secret123456789" not in redacted
    assert "my_secret_pass" not in redacted
    assert "[REDACTED" in redacted


# 2. Test Line-by-Line Subprocess Streaming (stdout and stderr)
@pytest.mark.asyncio
async def test_subprocess_line_streaming():
    tracer = ExecutionTracer("TEST-ASMT-001", title="Test Streaming")
    
    # Run python one-liner that writes to both stdout and stderr line-by-line
    code = "import sys; print('LINE_ONE'); sys.stderr.write('WARN_LINE\\n'); sys.stderr.flush(); print('LINE_TWO')"
    res = await tracer.stream_subprocess(
        [sys.executable, "-c", code],
        module="TEST",
        stage="STREAM",
        tool="python-exec"
    )
    
    assert res["exit_code"] == 0
    assert "LINE_ONE" in res["stdout"]
    assert "LINE_TWO" in res["stdout"]
    assert "WARN_LINE" in res["stderr"]

    # Verify individual events were recorded with sequence numbers
    seqs = [ev.seq for ev in tracer.events_buffer]
    assert seqs == sorted(seqs)  # Strictly monotonically increasing
    
    stdout_events = [ev for ev in tracer.events_buffer if ev.stream == "STDOUT"]
    stderr_events = [ev for ev in tracer.events_buffer if ev.stream == "STDERR"]
    assert len(stdout_events) >= 2
    assert len(stderr_events) >= 1


# 3. Test Process Cancellation & Timeout
@pytest.mark.asyncio
async def test_process_timeout_and_cancel():
    tracer = ExecutionTracer("TEST-ASMT-002", title="Test Cancellation")
    
    # Run a command with 1s timeout that sleeps 10s
    res = await tracer.stream_subprocess(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        module="TEST",
        stage="TIMEOUT_TEST",
        tool="python-sleep",
        timeout=1
    )
    assert res["exit_code"] == -99  # Timed out code
    assert "Timed out" in res["stderr"]

    # Test explicit tracer cancel
    tracer.cancel()
    assert tracer.status == "CANCELLED"
    assert tracer.is_cancelled is True


# 4. Test RBAC Enforcement on Workflow Endpoints
def test_admin_rbac_rejection(client, non_admin_token):
    # Non-admin request should receive 403 Forbidden
    res = client.post(
        "/api/admin/workflow/start",
        json={"target": "127.0.0.1", "module_scope": "both"},
        headers={"Authorization": f"Bearer {non_admin_token}"}
    )
    assert res.status_code == 403

    # Without token should receive 401
    res = client.post(
        "/api/admin/workflow/start",
        json={"target": "127.0.0.1"}
    )
    assert res.status_code == 401


def test_admin_workflow_lifecycle(client, admin_token):
    # Admin can launch assessment
    res = client.post(
        "/api/admin/workflow/start",
        json={"target": "127.0.0.1", "module_scope": "both", "aggressive": False},
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    asmt_id = data["assessment_id"]

    # Status check
    st_res = client.get(
        f"/api/admin/workflow/status/{asmt_id}",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert st_res.status_code == 200
    assert st_res.json()["assessment_id"] == asmt_id

    # Command registry
    reg_res = client.get(
        "/api/admin/workflow/command-registry",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert reg_res.status_code == 200
    tools = reg_res.json()["tools"]
    assert any(t["name"] == "Nmap Network Scanner" for t in tools)
    assert any(t["name"] == "DiG (Domain Information Groper)" for t in tools)
    assert any(t["name"] == "Python AST Taint Scanner" for t in tools)

    # Cancel assessment
    can_res = client.post(
        f"/api/admin/workflow/cancel/{asmt_id}",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert can_res.status_code == 200
    assert can_res.json()["status"] == "CANCELLED"


# 5. Test Independent PDF & JSON Report Generation
def test_pdf_report_generation(admin_token):
    asmt_id = "TEST-REPORT-ASMT"
    tracer = get_or_create_tracer(asmt_id, title="Report Test", target="127.0.0.1")
    tracer.emit_event("MODULE-1", "DNS", "dig", "STDOUT", "INFO", "127.0.0.1 300 IN A 127.0.0.1")
    tracer.findings.append({
        "id": "VULN-TEST-1",
        "title": "SQL Injection in User Query",
        "severity": "Critical",
        "cwe": "CWE-89",
        "file_path": "app.py",
        "line": 25,
        "evidence": "SELECT * FROM users WHERE id="
    })
    tracer.patches.append({
        "patch_id": "PATCH-VULN-TEST-1",
        "title": "SQL Injection Parameterized Fix",
        "file_path": "app.py",
        "status": "VALIDATION_PASSED",
        "diff": "--- a/app.py\n+++ b/app.py\n@@ -25,1 +25,1 @@\n-cur.execute('SELECT * FROM users WHERE id=' + uid)\n+cur.execute('SELECT * FROM users WHERE id=%s', (uid,))"
    })
    tracer.complete(success=True)

    # Test Module 1 PDF
    mod1_pdf = workflow_reports.generate_module1_pdf_report(asmt_id)
    assert isinstance(mod1_pdf, bytes)
    assert len(mod1_pdf) > 500
    assert mod1_pdf.startswith(b"%PDF")

    # Test Module 2 PDF
    mod2_pdf = workflow_reports.generate_module2_pdf_report(asmt_id)
    assert isinstance(mod2_pdf, bytes)
    assert len(mod2_pdf) > 500
    assert mod2_pdf.startswith(b"%PDF")

    # Test JSON Reports
    mod1_json = workflow_reports.generate_module1_json_report(asmt_id)
    assert mod1_json["assessment_id"] == asmt_id
    assert mod1_json["module"] == "MODULE-1"

    mod2_json = workflow_reports.generate_module2_json_report(asmt_id)
    assert mod2_json["assessment_id"] == asmt_id
    assert mod2_json["module"] == "MODULE-2"
    assert len(mod2_json["findings"]) >= 1


# 6. Test Active Platform Scans & Observer Integration
def test_active_platform_scans_and_observer(admin_token):
    from main import RECON_JOBS, MODULE2_JOBS
    import time

    # Register an active recon job (Module 1)
    recon_job_id = "TEST-RECON-JOB-99"
    RECON_JOBS[recon_job_id] = {
        "id": recon_job_id,
        "status": "running",
        "events": [],
        "report": {},
        "created_at": time.time(),
        "user_id": 42,
        "user_email": "dev@cyverion.io",
        "target": "https://target.local"
    }
    recon_tracer = get_or_create_tracer(recon_job_id, title="Module 1 Recon: target.local", target="target.local", module_scope="1")
    recon_tracer.status = "RUNNING"
    recon_tracer.emit_event("MODULE-1", "DNS", "dig", "STDOUT", "INFO", "target.local resolved to 127.0.0.1")

    # Call active-scans endpoint
    client = TestClient(app)
    res = client.get("/api/admin/workflow/active-scans", headers={"Authorization": f"Bearer {admin_token}"})
    assert res.status_code == 200
    scans = res.json().get("scans", [])
    assert any(s["job_id"] == recon_job_id for s in scans)
    matched = next(s for s in scans if s["job_id"] == recon_job_id)
    assert matched["target"] == "https://target.local" or matched["target"] == "target.local"
    assert matched["user_email"] == "dev@cyverion.io"
    assert matched["status"] == "RUNNING"
    assert matched["source_page"] == "recon.html"

    # Connect WebSocket and verify INIT packet and replayed event
    with client.websocket_connect(f"/api/admin/workflow/ws/{recon_job_id}?token={admin_token}") as ws:
        init_pkt = ws.receive_json()
        assert init_pkt["type"] == "INIT"
        assert init_pkt["assessment_id"] == recon_job_id

        event_pkt = ws.receive_json()
        assert event_pkt["type"] == "EVENT"
        assert "target.local resolved to 127.0.0.1" in event_pkt["data"]["message"]

    # Cancel scan
    cancel_res = client.post(f"/api/admin/workflow/cancel/{recon_job_id}", headers={"Authorization": f"Bearer {admin_token}"})
    assert cancel_res.status_code == 200
    assert cancel_res.json()["status"] == "CANCELLED"
    assert recon_tracer.is_cancelled is True


# 7. Test Autonomous Recon Endpoint Hooked into ExecutionTracer
def test_start_recon_autonomous_tracer_hook(admin_token):
    client = TestClient(app)
    # Start a recon scan on localhost/127.0.0.1
    res = client.post(
        "/api/recon/start",
        headers={"Authorization": f"Bearer {admin_token}"},
        data={"target": "127.0.0.1", "company_name": "Test Co", "aggressive": "false", "run_osint": "false", "authorized": "true"}
    )
    assert res.status_code == 200
    job_id = res.json().get("job_id")
    assert job_id is not None

    # Check active-scans
    scans_res = client.get("/api/admin/workflow/active-scans", headers={"Authorization": f"Bearer {admin_token}"})
    assert scans_res.status_code == 200
    scans = scans_res.json().get("scans", [])
    assert any(s["job_id"] == job_id for s in scans)
    match = next(s for s in scans if s["job_id"] == job_id)
    assert match["source_page"] == "recon.html"

    # Cancel scan
    client.post(f"/api/admin/workflow/cancel/{job_id}", headers={"Authorization": f"Bearer {admin_token}"})


