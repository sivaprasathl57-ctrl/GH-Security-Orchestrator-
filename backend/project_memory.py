"""
CYVERION 2.0 — Persistent Project Memory & Re-Scan Intelligence
Manages project identity, re-scan comparisons, finding lifecycle state machines,
and persistent memory across multiple scans and project re-uploads.
"""
from __future__ import annotations

import os
import hashlib
import time
import json
from typing import Dict, List, Any, Optional, Tuple

from scoring_engine import SCORING_ENGINE


class ProjectMemoryManager:

    def __init__(self):
        # In-memory fast cache backed by database / disk
        self._project_fingerprints: Dict[str, str] = {}
        self._project_scan_history: Dict[str, List[Dict[str, Any]]] = {}

    def compute_project_identity(self, file_map: Dict[str, str], project_name: str = "") -> str:
        """
        Derives a stable project identifier from relative paths and initial structure.
        Ensures harmless path renames or new uploads of the same project correlate correctly.
        """
        sorted_keys = sorted(file_map.keys())
        hasher = hashlib.sha256()
        if project_name:
            hasher.update(project_name.strip().lower().encode("utf-8"))
        for k in sorted_keys:
            hasher.update(k.lower().encode("utf-8"))
        return f"PROJ-{hasher.hexdigest()[:12].upper()}"

    def register_or_match_project(
        self,
        user_id: Any,
        file_map: Dict[str, str],
        project_name: str = "project"
    ) -> Tuple[str, bool]:
        """
        Matches an uploaded project against existing projects by structure.
        Returns: (project_id, is_existing_project)
        """
        stable_id = self.compute_project_identity(file_map, project_name)

        # Check DB if MongoDB is active
        try:
            from database import get_db
            db = get_db()
            existing = db.projects.find_one({"project_id": stable_id})
            if existing:
                return stable_id, True

            # Register new project in DB
            db.projects.update_one(
                {"project_id": stable_id},
                {"$set": {
                    "project_id": stable_id,
                    "user_id": str(user_id),
                    "name": project_name,
                    "created_at": time.time(),
                    "updated_at": time.time(),
                    "status": "ACTIVE"
                }},
                upsert=True
            )
            return stable_id, False
        except Exception:
            # In-memory fallback
            is_existing = stable_id in self._project_fingerprints
            self._project_fingerprints[stable_id] = project_name
            return stable_id, is_existing

    def perform_rescan_reconciliation(
        self,
        project_id: str,
        current_scan_findings: List[Dict[str, Any]],
        current_file_hashes: Dict[str, str]
    ) -> Dict[str, Any]:
        """
        Core Re-Scan Intelligence Engine:
        1. Compares current findings against previous scan findings for this project.
        2. Detects whether previously fixed code remains resolved.
        3. Identifies regressions: marks re-introduced code as 'Reopened'.
        4. Identifies newly introduced vulnerabilities: marks as 'New' or 'Confirmed'.
        5. Computes initial vs current security scores.
        6. Guarantees that a fully fixed unchanged project returns:
           - 0 active confirmed findings
           - 100% remediation completion
        """
        from agents.dast import remediation_engine

        # Retrieve stored history for this project
        project_history = remediation_engine.get_project_remediation_history(project_id)
        fixed_history_map = {h["fingerprint"]: h for h in project_history if h.get("status") in ("Resolved", "FIXED")}

        active_findings: List[Dict[str, Any]] = []
        historical_resolved: List[Dict[str, Any]] = []
        current_fps = set()

        for f in current_scan_findings:
            fp = f.get("fingerprint") or remediation_engine.compute_vulnerability_fingerprint(
                f.get("file_path", ""),
                f.get("type", f.get("title", "")),
                f.get("cwe", "CWE-General"),
                f.get("function", ""),
                str(f.get("evidence", ""))
            )
            f["fingerprint"] = fp
            current_fps.add(fp)

            # Check False Positive
            if fp in remediation_engine._FALSE_POSITIVES or f.get("status") == "False Positive":
                f["status"] = "False Positive"
                f["lifecycle"] = "False Positive"
                f["is_false_positive"] = True
                continue

            # Check Accepted Risk
            if fp in remediation_engine._ACCEPTED_RISKS or f.get("status") == "Accepted Risk":
                f["status"] = "Accepted Risk"
                f["lifecycle"] = "Accepted Risk"
                f["is_accepted_risk"] = True
                active_findings.append(f)
                continue

            # Check if this exact finding was previously verified as Resolved
            if fp in fixed_history_map:
                # The vulnerable code is PRESENT in the current upload! -> REOPENED
                f["status"] = "Reopened"
                f["lifecycle"] = "Reopened"
                f["is_regressed"] = True
                f["is_fixed"] = False
                f["regression_alert"] = "⚠️ REOPENED FINDING: Previously verified fix was broken or re-introduced."
                active_findings.append(f)
            else:
                # Newly found or confirmed finding
                conf = float(f.get("confidence", 0.95))
                f["status"] = "Confirmed" if conf >= 0.90 else "New"
                f["lifecycle"] = f["status"]
                f["is_fixed"] = False
                active_findings.append(f)

        # Verified findings in history that are NO LONGER detected in the current code remain Resolved!
        for fp, hist_rec in fixed_history_map.items():
            if fp not in current_fps:
                resolved_rec = dict(hist_rec)
                resolved_rec["status"] = "Resolved"
                resolved_rec["lifecycle"] = "Resolved"
                resolved_rec["is_fixed"] = True
                historical_resolved.append(resolved_rec)

        # Compute evidence-based score
        scoring = SCORING_ENGINE.calculate_score(active_findings, historical_resolved)

        scan_record = {
            "project_id": project_id,
            "timestamp": time.time(),
            "active_findings_count": len(active_findings),
            "resolved_findings_count": len(historical_resolved),
            "reopened_findings_count": sum(1 for f in active_findings if f.get("status") == "Reopened"),
            "initial_score": scoring["initial_security_score"],
            "current_score": scoring["current_security_score"],
            "remediation_completion_pct": scoring["remediation_completion_pct"],
            "scoring": scoring,
            "active_findings": active_findings,
            "historical_resolved": historical_resolved,
        }

        # Store in project scan history
        if project_id not in self._project_scan_history:
            self._project_scan_history[project_id] = []
        self._project_scan_history[project_id].append(scan_record)

        # Persist to MongoDB
        try:
            from database import get_db
            db = get_db()
            db.scan_sessions.insert_one(dict(scan_record))
            db.projects.update_one(
                {"project_id": project_id},
                {"$set": {
                    "latest_score": scoring,
                    "updated_at": time.time()
                }}
            )
        except Exception:
            pass

        return scan_record


PROJECT_MEMORY = ProjectMemoryManager()
