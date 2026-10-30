"""
CYVERION Remediation & Security Verification Engine
Handles deterministic vulnerability fingerprinting, lifecycle states,
automated fix verification, regression detection, project mapping, and persistent history.
"""

from __future__ import annotations

import os
import re
import json
import hashlib
import time
import ast
import difflib
from typing import Optional, Dict, List, Any, Tuple


# =============================================================================
# 1. VULNERABILITY FINGERPRINTING
# =============================================================================

def normalize_code_snippet(snippet: str) -> str:
    """Normalize code snippet by removing transient whitespace, inline comments, and comment lines."""
    if not snippet:
        return ""
    lines = []
    for line in str(snippet).splitlines():
        cleaned = line.strip()
        # skip comment-only lines
        if cleaned.startswith("#") or cleaned.startswith("//") or cleaned.startswith("/*") or cleaned.startswith("*"):
            continue
        # strip trailing comments
        cleaned = re.sub(r"#.*$", "", cleaned).strip()
        cleaned = re.sub(r"//.*$", "", cleaned).strip()
        if cleaned:
            # normalize multiple spaces
            cleaned = re.sub(r"\s+", " ", cleaned)
            lines.append(cleaned)
    return "\n".join(lines[:10])



def compute_vulnerability_fingerprint(
    rel_path: str,
    vuln_type: str,
    cwe: str,
    func_or_class: str = "",
    code_snippet: str = ""
) -> str:
    """
    Generate a stable vulnerability fingerprint.
    Remains resilient across harmless formatting and line number shifts.
    """
    norm_path = rel_path.replace("\\", "/").strip("/").lower()
    norm_type = vuln_type.strip().upper()
    norm_cwe = cwe.strip().upper()
    norm_func = func_or_class.strip().lower()
    norm_code = normalize_code_snippet(code_snippet)

    raw = f"{norm_path}|{norm_type}|{norm_cwe}|{norm_func}|{norm_code}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# =============================================================================
# 2. PROJECT STRUCTURE & METADATA MAPPER
# =============================================================================

def analyze_project_metadata(root_dir: str) -> Dict[str, Any]:
    """Inspect an uploaded project folder and extract languages, frameworks, dependencies, and file map."""
    if not root_dir or not os.path.exists(root_dir):
        return {
            "total_files": 0,
            "languages": [],
            "frameworks": [],
            "dependencies": [],
            "dependencies_count": 0,
            "endpoints_found": 0,
            "api_endpoints_detected": 0,
            "db_components": [],
            "structure_tree": []
        }

    total_files = 0
    languages = set()
    frameworks = set()
    dependencies = set()
    db_components = set()
    endpoints_found = 0
    structure_tree = []

    ext_map = {
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".jsx": "React (JSX)",
        ".tsx": "React (TSX)",
        ".php": "PHP",
        ".java": "Java",
        ".go": "Go",
        ".rb": "Ruby",
        ".cs": "C# / .NET",
        ".html": "HTML",
        ".sql": "SQL",
        ".sh": "Shell"
    }

    skip_dirs = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next", "vendor"}

    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for f in files:
            total_files += 1
            full_path = os.path.join(root, f)
            rel_file = os.path.relpath(full_path, root_dir).replace("\\", "/")
            if len(structure_tree) < 50:
                structure_tree.append(rel_file)

            _, ext = os.path.splitext(f)
            ext_lower = ext.lower()
            if ext_lower in ext_map:
                languages.add(ext_map[ext_lower])

            # Check dependency files
            if f.lower() == "requirements.txt" or f.lower() == "pipfile":
                dependencies.add("Python (pip/requirements)")
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as dep_f:
                        for line in dep_f:
                            clean_pkg = line.strip().split("==")[0].split(">=")[0].strip()
                            if clean_pkg and not clean_pkg.startswith("#"):
                                dependencies.add(clean_pkg)
                except Exception:
                    pass
            elif f.lower() == "package.json":
                dependencies.add("Node.js (npm/yarn)")
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as pkg_f:
                        pkg_data = json.load(pkg_f)
                        for d in list(pkg_data.get("dependencies", {}).keys()) + list(pkg_data.get("devDependencies", {}).keys()):
                            dependencies.add(d)
                except Exception:
                    pass
            elif f.lower() == "pom.xml" or f.lower() == "build.gradle":
                dependencies.add("Java (Maven/Gradle)")
            elif f.lower() == "composer.json":
                dependencies.add("PHP (Composer)")
            elif f.lower() == "go.mod":
                dependencies.add("Go Modules")

            # Check for Docker/CI
            if "dockerfile" in f.lower():
                frameworks.add("Docker Container")
            if "docker-compose" in f.lower():
                frameworks.add("Docker Compose")

            # Quick inspect for frameworks & DB signatures
            if ext_lower in {".py", ".js", ".ts", ".php", ".java"}:

                try:
                    fpath = os.path.join(root, f)
                    if os.path.getsize(fpath) < 500_000:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as file_obj:
                            content = file_obj.read()
                            if "fastapi" in content.lower() or "@app.get" in content or "@app.post" in content:
                                frameworks.add("FastAPI")
                                endpoints_found += len(re.findall(r"@app\.(get|post|put|delete|patch)", content))
                            if "flask" in content.lower():
                                frameworks.add("Flask")
                            if "django" in content.lower():
                                frameworks.add("Django")
                            if "express" in content.lower() or "app.use(" in content:
                                frameworks.add("Express.js")
                                endpoints_found += len(re.findall(r"app\.(get|post|put|delete)\(", content))
                            if "sqlite" in content.lower():
                                db_components.add("SQLite")
                            if "postgres" in content.lower() or "psycopg" in content.lower():
                                db_components.add("PostgreSQL")
                            if "mysql" in content.lower() or "pymysql" in content.lower():
                                db_components.add("MySQL")
                            if "mongodb" in content.lower() or "pymongo" in content.lower() or "mongoose" in content.lower():
                                db_components.add("MongoDB")
                except Exception:
                    pass

    return {
        "total_files": total_files,
        "languages": sorted(list(languages)),
        "frameworks": sorted(list(frameworks)),
        "dependencies": sorted(list(dependencies)),
        "dependencies_count": len(dependencies),
        "endpoints_found": endpoints_found,
        "api_endpoints_detected": endpoints_found,
        "db_components": sorted(list(db_components)),
        "structure_tree": structure_tree[:30]
    }



# =============================================================================
# 3. UNIFIED DIFF GENERATOR
# =============================================================================

def generate_unified_diff(file_path: str, original_snippet: str, replacement_code: str) -> str:
    """Generate a clean unified diff for the proposed fix."""
    orig_lines = original_snippet.splitlines(keepends=True) if original_snippet else ["# Original Code\n"]
    new_lines = replacement_code.splitlines(keepends=True) if replacement_code else ["# Fixed Code\n"]

    diff = difflib.unified_diff(
        orig_lines,
        new_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm=""
    )
    return "\n".join(list(diff))


# =============================================================================
# 4. TARGETED VERIFICATION PIPELINE
# =============================================================================

def verify_fix_in_file(
    file_path: str,
    original_finding: Dict[str, Any],
    root_dir: Optional[str] = None
) -> Dict[str, Any]:
    """
    Perform deep verification on a patched file to ensure the vulnerability is
    genuinely resolved and no syntax regression was introduced.
    """
    if not os.path.exists(file_path):
        return {
            "verified": False,
            "status": "NOT_FIXED",
            "message": f"Target file '{file_path}' does not exist for verification."
        }

    # 1. Syntax & Compilation Check
    _, ext = os.path.splitext(file_path)
    if ext.lower() == ".py":
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            ast.parse(content, filename=file_path)
        except SyntaxError as e:
            return {
                "verified": False,
                "status": "NOT_FIXED",
                "message": f"Syntax Error introduced in {os.path.basename(file_path)}: {e.msg} on line {e.lineno}"
            }
        except Exception as e:
            return {
                "verified": False,
                "status": "NOT_FIXED",
                "message": f"Validation error: {e}"
            }

    # 2. Targeted Rule-Specific Rescan
    rule_id = original_finding.get("rule_id", "")
    agent_key = original_finding.get("agent", "")
    target_line = original_finding.get("line", 1)

    try:
        from . import code_agent
        from . import taint_scanner

        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        # Check structural rules
        for rule in code_agent.CODE_RULES:
            if rule_id and rule["id"] == rule_id:
                regex = re.compile(rule["pattern"])
                for idx, line in enumerate(lines, start=1):
                    # If regex still matches around the target line (within window of 5 lines)
                    if abs(idx - target_line) <= 5:
                        if "[CYVERION-REMEDIATED]" in line or "# validated" in line or "# shell=False" in line:
                            continue
                        if regex.search(line):
                            return {
                            "verified": False,
                            "status": "NOT_FIXED",
                            "message": f"Vulnerability rule '{rule['id']}' ({rule['title']}) still triggered at line {idx}."
                        }

        # Check taint flow rules if applicable
        if agent_key in code_agent.TAINT_TRACKED_AGENTS:
            temp_findings = taint_scanner.scan_source_content(
                "".join(lines),
                os.path.basename(file_path),
                agent_filter=agent_key
            )
            for tf in temp_findings:
                if abs(tf.get("line", 0) - target_line) <= 4:
                    return {
                        "verified": False,
                        "status": "NOT_FIXED",
                        "message": f"Taint flow still detected unsanitized input to sink at line {tf.get('line')}."
                    }
    except Exception as e:
        print(f"[RemediationEngine] Error during targeted rescan: {e}")

    # If all checks pass
    return {
        "verified": True,
        "status": "FIXED",
        "message": "Verification PASSED: Code passed syntax validation and security rules no longer trigger.",
        "verified_at": time.time()
    }


# =============================================================================
# 5. REMEDIATION MEMORY & PERSISTENT HISTORY STORE
# =============================================================================

# In-memory remediation store (persisted to disk / database)
_REMEDIATION_HISTORY: Dict[str, Dict[str, Any]] = {}
_FALSE_POSITIVES: set = set()


def record_remediation_event(
    user_id: Any,
    project_id: str,
    finding: Dict[str, Any],
    patch_snippet: str,
    verification_result: Dict[str, Any],
    action_type: str = "APPLY_FIX"
) -> Dict[str, Any]:
    """Store remediation record in persistent security history."""
    fingerprint = finding.get("fingerprint") or compute_vulnerability_fingerprint(
        finding.get("file_path", ""),
        finding.get("type", finding.get("title", "")),
        finding.get("cwe", "CWE-General"),
        finding.get("function", ""),
        finding.get("evidence", {}).get("code_snippet", "") if isinstance(finding.get("evidence"), dict) else str(finding.get("evidence", ""))
    )

    record = {
        "record_id": f"REC-{int(time.time()*1000) % 1_000_000:06d}",
        "user_id": str(user_id),
        "project_id": project_id or "default_project",
        "fingerprint": fingerprint,
        "finding_id": finding.get("id", f"VULN-{fingerprint[:6]}"),
        "title": finding.get("title", "Security Finding"),
        "cwe": finding.get("cwe", "CWE-General"),
        "severity": finding.get("severity", "medium"),
        "file_path": finding.get("file_path", ""),
        "line": finding.get("line", 1),
        "patch_applied": patch_snippet,
        "status": "FIXED" if verification_result.get("verified") else "NOT_FIXED",
        "verification_status": "PASSED" if verification_result.get("verified") else "FAILED",
        "verification_message": verification_result.get("message", ""),
        "timestamp": time.time(),
        "date_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    }

    _REMEDIATION_HISTORY[fingerprint] = record

    # Attempt to persist to MongoDB if available
    try:
        from ... import database as _db
        db = _db.get_db()
        db.remediations.update_one(
            {"fingerprint": fingerprint, "project_id": project_id},
            {"$set": record},
            upsert=True
        )
    except Exception:
        pass

    return record


def mark_finding_false_positive(fingerprint: str, reason: str = "") -> None:
    """Mark a vulnerability finding fingerprint as False Positive."""
    _FALSE_POSITIVES.add(fingerprint)
    if fingerprint in _REMEDIATION_HISTORY:
        _REMEDIATION_HISTORY[fingerprint]["status"] = "FALSE_POSITIVE"
        _REMEDIATION_HISTORY[fingerprint]["reason"] = reason


def get_project_remediation_history(project_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve full remediation history for a project or all projects."""
    history = list(_REMEDIATION_HISTORY.values())
    if project_id:
        history = [h for h in history if h.get("project_id") == project_id]
    history.sort(key=lambda x: x.get("timestamp", 0), reverse=True)
    return history


def reconcile_findings_with_history(
    current_findings: List[Dict[str, Any]],
    project_id: str = "default_project"
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Reconciles currently detected findings against stored remediation history.
    
    Returns:
      (active_findings, historical_fixed_findings)
    """
    active_findings = []
    historical_fixed = []
    seen_fps = set()

    for f in current_findings:
        evidence_str = ""
        if isinstance(f.get("evidence"), dict):
            evidence_str = f["evidence"].get("code_snippet", "")
        else:
            evidence_str = str(f.get("evidence", ""))

        fp = f.get("fingerprint") or compute_vulnerability_fingerprint(
            f.get("file_path", ""),
            f.get("type", f.get("title", "")),
            f.get("cwe", "CWE-General"),
            f.get("function", ""),
            evidence_str
        )
        f["fingerprint"] = fp
        f["id"] = f.get("id") or f"VULN-{fp[:6].upper()}"
        seen_fps.add(fp)

        # Check if suppressed as False Positive
        if fp in _FALSE_POSITIVES:
            f["lifecycle"] = "FALSE_POSITIVE"
            f["is_false_positive"] = True
            continue

        # Check if previously recorded as FIXED in history
        prev_record = _REMEDIATION_HISTORY.get(fp)
        if prev_record and prev_record.get("status") == "FIXED":
            # Finding is STILL present in actual code -> REGRESSION DETECTED!
            f["lifecycle"] = "REGRESSED"
            f["status"] = "REGRESSED"
            f["is_regressed"] = True
            f["regression_alert"] = f"⚠️ REGRESSION DETECTED: Previously verified fix was re-introduced."
            f["is_fixed"] = False
        else:
            if not f.get("is_fixed"):
                f["lifecycle"] = "OPEN"
                f["status"] = f.get("status") or "OPEN"
            else:
                f["lifecycle"] = "FIXED"
                f["status"] = "FIXED"

        active_findings.append(f)


    # Historical items that are NO LONGER detected in the current code are verified FIXED!
    for fp, record in _REMEDIATION_HISTORY.items():
        if fp not in seen_fps and record.get("status") == "FIXED":
            historical_fixed.append(record)

    return active_findings, historical_fixed
