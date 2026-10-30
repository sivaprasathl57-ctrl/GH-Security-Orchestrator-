import pytest
from fastapi.testclient import TestClient
import main
from auth import create_access_token
from database import save_recon_job, get_db

client = TestClient(main.app)

def test_recon_stop_endpoint():
    token = create_access_token(data={"sub": "1", "role": "admin", "id": 1})
    headers = {"Authorization": f"Bearer {token}"}
    
    # 1. Start a fake recon job in memory
    job_id = "test_recon_stop_123"
    main.RECON_JOBS[job_id] = {
        "job_id": job_id,
        "target": "example.com",
        "status": "running",
        "log": [],
        "report": {},
    }
    
    # 2. Call stop endpoint
    res = client.post(f"/api/recon/stop/{job_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "cancelled"
    
    # Verify job status in memory
    assert main.RECON_JOBS[job_id]["status"] == "cancelled"

def test_module2_stop_endpoint():
    token = create_access_token(data={"sub": "1", "role": "admin", "id": 1})
    headers = {"Authorization": f"Bearer {token}"}
    
    job_id = "test_mod2_stop_456"
    main.MODULE2_JOBS[job_id] = {
        "job_id": job_id,
        "target": "example.com",
        "status": "running",
        "log": [],
        "report": {},
    }
    
    res = client.post(f"/api/module2/stop/{job_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "cancelled"
    assert main.MODULE2_JOBS[job_id]["status"] == "cancelled"

def test_history_sanitization_of_zombie_running():
    token = create_access_token(data={"sub": "1", "role": "admin", "id": 1})
    headers = {"Authorization": f"Bearer {token}"}
    
    db = get_db()
    zombie_id = "zombie_test_789"
    db.recon_jobs.delete_many({"job_id": zombie_id})
    save_recon_job(1, zombie_id, "https://zombie.com", "Zombie Corp", False, False, True)
    # Ensure it's marked running in DB but NOT in memory
    db.recon_jobs.update_one({"job_id": zombie_id}, {"$set": {"status": "running"}})
    if zombie_id in main.RECON_JOBS:
        del main.RECON_JOBS[zombie_id]
        
    res = client.get("/api/recon/history", headers=headers)
    assert res.status_code == 200
    hist = res.json().get("history", [])
    zombie_entry = next((h for h in hist if h["job_id"] == zombie_id), None)
    assert zombie_entry is not None
    assert zombie_entry["status"] in ("completed", "cancelled")
    
    # Clean up
    db.recon_jobs.delete_many({"job_id": zombie_id})
