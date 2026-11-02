"""
Module 2 Orchestrator — Active Vulnerability & Security AI Agent
Orchestrates active black-box DAST testing, AST SAST scanning, project metadata analysis,
vulnerability fingerprinting, and history reconciliation.
"""
from __future__ import annotations

import asyncio
import time
from typing import AsyncGenerator, Dict, Any, List
from urllib.parse import urlparse

from . import crawler, xss_agent, sqli_agent, csrf_agent, idor_agent
from . import path_traversal_agent, auth_agent, ssrf_upload_agent, misconfig_agent
from . import code_agent
from . import ml_agent
from . import remediation_engine
from .http_client import new_session

AGENT_REGISTRY = {
    "xss":             ("Cross-Site Scripting (XSS)", xss_agent),
    "sqli":            ("SQL Injection", sqli_agent),
    "csrf":            ("CSRF", csrf_agent),
    "idor":            ("IDOR", idor_agent),
    "path_traversal":  ("Path Traversal / LFI", path_traversal_agent),
    "auth":            ("Authentication & Authorization", auth_agent),
    "ssrf_upload":     ("SSRF & File Upload", ssrf_upload_agent),
    "misconfig":       ("Security Misconfiguration", misconfig_agent),
}


def _normalize_target(target: str):
    if "://" not in target:
        target = f"https://{target}"
    parsed = urlparse(target)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    return base_url


async def run_scan(
    job: dict,
    target: str,
    selected_agents: list,
    aggressive: bool = False,
    root_dir: str = None
) -> AsyncGenerator[dict, None]:

    def emit(agent, status, message, findings_count=None):
        ev = {
            "job_id": job["id"],
            "agent": agent,
            "status": status,
            "message": message,
            "timestamp": time.time()
        }
        if findings_count is not None:
            ev["findings_count"] = findings_count
        job["events"].append(ev)
        return ev

    job["status"] = "running"
    job["report"]["findings"] = []
    all_findings = []
    agents_to_run = [a for a in selected_agents if a in AGENT_REGISTRY] or list(AGENT_REGISTRY.keys())
    project_id = job.get("project_id", "default_project")

    # ---- Project Structure & Metadata Analysis ----
    if root_dir:
        yield emit("project_mapper", "started", "Analyzing project structure, languages, frameworks, and dependencies...")
        try:
            metadata = await asyncio.to_thread(remediation_engine.analyze_project_metadata, root_dir)
            job["report"]["project_metadata"] = metadata
            lang_summary = ", ".join(metadata.get("languages", ["Unknown"]))
            yield emit("project_mapper", "completed", f"Project mapped: {metadata.get('total_files', 0)} files ({lang_summary}).")
        except Exception as e:
            job["report"]["project_metadata"] = {"error": str(e)}
            yield emit("project_mapper", "error", f"Project analysis failed: {e}")

    # ---- Live active testing against a target URL (if provided) ----
    if target:
        base_url = _normalize_target(target)
        job["report"]["target"] = base_url
        session = new_session()

        yield emit("mapper", "started", f"Crawling {base_url} to discover real forms, parameters, and endpoints...")
        try:
            crawl = await asyncio.to_thread(crawler.crawl, base_url, session)
            job["report"]["crawl"] = crawl
            job["report"]["base_url"] = base_url
            yield emit("mapper", "completed",
                        f"Mapped {crawl.get('pages_crawled', 0)} page(s): {len(crawl.get('forms', []))} form(s), "
                        f"{len(crawl.get('query_points', []))} parameterized URL(s), "
                        f"{len(crawl.get('path_id_points', []))} numeric path ID(s).")
        except Exception as e:
            job["report"]["crawl"] = {"error": str(e)}
            job["report"]["base_url"] = base_url
            yield emit("mapper", "error", f"Target mapping failed: {e}")

        for key in agents_to_run:
            label, module = AGENT_REGISTRY[key]
            yield emit(key, "started", f"{label} agent sending live test requests to {base_url}...")
            try:
                findings = await asyncio.to_thread(module.run, session, job["report"], aggressive)
                for f in findings:
                    f["agent"] = key
                    f["agent_label"] = label
                    f["finding_type"] = "live_request"
                    f["confidence"] = f.get("confidence", 0.95)
                    # Generate stable fingerprint
                    f["fingerprint"] = remediation_engine.compute_vulnerability_fingerprint(
                        f.get("url", base_url),
                        f.get("type", key),
                        f.get("cwe", "CWE-General"),
                        f.get("parameter", ""),
                        str(f.get("evidence", ""))
                    )
                    f["id"] = f.get("id") or f"VULN-{f['fingerprint'][:6].upper()}"
                all_findings.extend(findings)
                job["report"]["findings"] = all_findings
                if findings:
                    yield emit(key, "completed", f"{label} complete — {len(findings)} finding(s).", len(findings))
                else:
                    yield emit(key, "completed", f"{label} complete — no issues detected.", 0)
            except Exception as e:
                yield emit(key, "error", f"{label} agent failed: {e}")

    # ---- Source-code scan against an uploaded project folder (if provided) ----
    if root_dir:
        for key in agents_to_run:
            label = code_agent.AGENT_LABELS.get(key, key)
            yield emit(key, "started", f"{label} agent scanning source code with AST taint flow analysis...")
            try:
                findings = await asyncio.to_thread(code_agent.scan_category, key, root_dir)
                for f in findings:
                    f["agent"] = key
                    f["agent_label"] = label
                    f["finding_type"] = "source_code"
                    f["confidence"] = f.get("confidence", 0.96)
                    # Compute fingerprint
                    snippet = f.get("evidence", {}).get("code_snippet", "") if isinstance(f.get("evidence"), dict) else str(f.get("evidence", ""))
                    f["fingerprint"] = remediation_engine.compute_vulnerability_fingerprint(
                        f.get("file_path", ""),
                        f.get("type", f.get("title", key)),
                        f.get("cwe", "CWE-General"),
                        f.get("function", ""),
                        snippet
                    )
                    f["id"] = f.get("id") or f"VULN-{f['fingerprint'][:6].upper()}"
                    # Generate unified diff
                    if f.get("suggested_fix"):
                        f["diff"] = remediation_engine.generate_unified_diff(
                            f.get("file_path", "source"),
                            snippet,
                            f.get("suggested_fix")
                        )
                all_findings.extend(findings)
                job["report"]["findings"] = all_findings
                if findings:
                    yield emit(key, "completed", f"{label} source scan complete — {len(findings)} finding(s).", len(findings))
                else:
                    yield emit(key, "completed", f"{label} source scan complete — no matching patterns found.", 0)
            except Exception as e:
                yield emit(key, "error", f"{label} source scan failed: {e}")

        # ---- Trained AI model scan (backend/ml) ----
        yield emit(ml_agent.AGENT_KEY, "started", f"{ml_agent.AGENT_LABEL} scanning uploaded source code with the trained model...")
        try:
            ml_findings = await asyncio.to_thread(ml_agent.scan_directory, root_dir)
            for f in ml_findings:
                f["confidence"] = f.get("confidence", 0.92)
                snippet = f.get("evidence", {}).get("code_snippet", "") if isinstance(f.get("evidence"), dict) else str(f.get("evidence", ""))
                f["fingerprint"] = remediation_engine.compute_vulnerability_fingerprint(
                    f.get("file_path", ""),
                    f.get("type", "ML_INSECURE_CODE"),
                    f.get("cwe", "CWE-General"),
                    "",
                    snippet
                )
                f["id"] = f.get("id") or f"VULN-{f['fingerprint'][:6].upper()}"
            all_findings.extend(ml_findings)
            job["report"]["findings"] = all_findings
            if ml_findings:
                yield emit(ml_agent.AGENT_KEY, "completed", f"{ml_agent.AGENT_LABEL} complete — {len(ml_findings)} finding(s).", len(ml_findings))
            else:
                yield emit(ml_agent.AGENT_KEY, "completed", f"{ml_agent.AGENT_LABEL} complete — no issues detected.", 0)
        except Exception as e:
            yield emit(ml_agent.AGENT_KEY, "error", f"{ml_agent.AGENT_LABEL} failed: {e}")

    # ---- Reconcile with Persistent Remediation History ----
    active_findings, historical_fixed = remediation_engine.reconcile_findings_with_history(
        all_findings,
        project_id
    )

    job["report"]["findings"] = active_findings
    job["report"]["remediation_history"] = historical_fixed
    job["report"]["executive_summary"] = _build_executive_summary(active_findings, agents_to_run, historical_fixed)
    job["status"] = "completed"

    fixed_count = len(historical_fixed)
    regressed_count = sum(1 for f in active_findings if f.get("is_regressed"))
    status_msg = f"Module 2 scan finished: {len(active_findings)} active finding(s)"
    if fixed_count > 0:
        status_msg += f", {fixed_count} verified previously fixed"
    if regressed_count > 0:
        status_msg += f", ⚠️ {regressed_count} REGRESSION(S) DETECTED"
    yield emit("summary", "completed", status_msg)


def _build_executive_summary(findings: list, agents_run: list, historical_fixed: list = None) -> dict:
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    initial_sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts = {
        "New": 0,
        "Confirmed": 0,
        "False Positive": 0,
        "Accepted Risk": 0,
        "Fix Proposed": 0,
        "Fix Applied": 0,
        "Verification Pending": 0,
        "Resolved": 0,
        "Reopened": 0,
    }
    
    regressions_count = 0
    active_findings_count = 0
    resolved_count = len(historical_fixed) if historical_fixed else 0

    for f in findings:
        status = f.get("status") or "New"
        if status in status_counts:
            status_counts[status] += 1
        elif status == "FIXED":
            status_counts["Resolved"] += 1
        elif status == "FALSE_POSITIVE":
            status_counts["False Positive"] += 1
        elif status == "REGRESSED":
            status_counts["Reopened"] += 1

        sev = (f.get("severity") or "info").lower()
        if sev not in initial_sev_counts:
            sev = "info"
        initial_sev_counts[sev] += 1

        is_resolved = status in ("Resolved", "FIXED") or f.get("is_fixed", False)
        is_fp = status in ("False Positive", "FALSE_POSITIVE") or f.get("is_false_positive", False)
        
        if not is_resolved and not is_fp:
            active_findings_count += 1
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
        elif is_resolved:
            resolved_count += 1

        if status == "Reopened" or f.get("is_regressed"):
            regressions_count += 1

    # Initial Score calculation (before verified remediation)
    init_score = 100
    init_score -= initial_sev_counts["critical"] * 25
    init_score -= initial_sev_counts["high"] * 12
    init_score -= initial_sev_counts["medium"] * 5
    init_score -= initial_sev_counts["low"] * 2
    initial_score = max(0, min(100, init_score))

    # Current Score calculation (reflecting verified resolved findings)
    curr_score = 100
    curr_score -= sev_counts["critical"] * 25
    curr_score -= sev_counts["high"] * 12
    curr_score -= sev_counts["medium"] * 5
    curr_score -= sev_counts["low"] * 2
    current_score = max(0, min(100, curr_score))

    if current_score >= 80:
        rating = "Good"
    elif current_score >= 55:
        rating = "Needs Attention"
    else:
        rating = "At Risk"

    total_trackable = active_findings_count + resolved_count
    if total_trackable > 0:
        remediation_pct = round((resolved_count / total_trackable) * 100.0, 1)
    else:
        remediation_pct = 100.0 if not findings else 0.0

    by_agent = {}
    for f in findings:
        ag = f.get("agent", "dast")
        by_agent[ag] = by_agent.get(ag, 0) + 1

    return {
        "risk_score": current_score,
        "initial_security_score": initial_score,
        "current_security_score": current_score,
        "risk_rating": rating,
        "total_findings": len(findings),
        "active_findings": active_findings_count,
        "fixed_findings_count": resolved_count,
        "resolved_count": resolved_count,
        "reopened_count": regressions_count,
        "regressions_count": regressions_count,
        "remediation_completion_pct": remediation_pct,
        "severity_counts": sev_counts,
        "initial_severity_counts": initial_sev_counts,
        "status_counts": status_counts,
        "findings_by_agent": by_agent,
        "agents_run": agents_run,
    }
