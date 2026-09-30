"""
CYVERION Security AI — Controlled Tool Layer & Sandbox
Provides sandboxed, permission-checked tools for the autonomous Security Agent:
- project_list_files
- read_file
- search_code
- find_function
- analyze_dependencies
- run_sast
- run_secret_scan
- run_dependency_scan
- generate_patch
- verify_fix
- get_project_history
- get_vulnerability_history
"""
from __future__ import annotations

import os
import re
import ast
import json
from typing import Any, Dict, List, Optional


class ToolPermissionSandbox:
    """Restricts file access to authorized workspace project directories."""

    @staticmethod
    def validate_safe_path(root_dir: str, rel_path: str) -> str:
        """Ensure rel_path does not escape root_dir via directory traversal."""
        if not root_dir or not os.path.exists(root_dir):
            raise PermissionError("Project root directory does not exist or is inaccessible.")
        
        norm_root = os.path.abspath(root_dir)
        target_path = os.path.abspath(os.path.join(norm_root, rel_path.lstrip("/\\")))
        if not target_path.startswith(norm_root):
            raise PermissionError(f"Access Denied: Path '{rel_path}' escapes the project sandbox.")
        return target_path


class CyverionSecurityTools:
    """Registry of auditable tools available to CYVERION Security Agent."""

    @staticmethod
    def project_list_files(root_dir: str, sub_path: str = "") -> List[str]:
        safe_dir = ToolPermissionSandbox.validate_safe_path(root_dir, sub_path)
        file_list = []
        skip_dirs = {".git", "node_modules", "venv", "__pycache__"}
        for root, dirs, files in os.walk(safe_dir):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for f in files:
                rel = os.path.relpath(os.path.join(root, f), root_dir).replace("\\", "/")
                file_list.append(rel)
        return file_list[:200]

    @staticmethod
    def read_file(root_dir: str, file_path: str, start_line: int = 1, end_line: int = 200) -> str:
        safe_file = ToolPermissionSandbox.validate_safe_path(root_dir, file_path)
        if not os.path.isfile(safe_file):
            return f"Error: File '{file_path}' does not exist."
        try:
            with open(safe_file, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            start = max(1, start_line) - 1
            end = min(len(lines), end_line)
            return "".join(lines[start:end])
        except Exception as e:
            return f"Error reading file: {e}"

    @staticmethod
    def search_code(root_dir: str, pattern: str, is_regex: bool = False) -> List[Dict[str, Any]]:
        results = []
        files = CyverionSecurityTools.project_list_files(root_dir)
        flags = re.IGNORECASE
        compiled = re.compile(pattern, flags) if is_regex else None

        for rel_file in files:
            safe_file = ToolPermissionSandbox.validate_safe_path(root_dir, rel_file)
            try:
                with open(safe_file, "r", encoding="utf-8", errors="ignore") as f:
                    for idx, line in enumerate(f, start=1):
                        matched = compiled.search(line) if compiled else (pattern.lower() in line.lower())
                        if matched:
                            results.append({
                                "file": rel_file,
                                "line": idx,
                                "content": line.strip()[:150]
                            })
                            if len(results) >= 50:
                                return results
            except Exception:
                pass
        return results

    @staticmethod
    def analyze_dependencies(root_dir: str) -> Dict[str, Any]:
        try:
            from agents.dast import remediation_engine
            return remediation_engine.analyze_project_metadata(root_dir)
        except Exception as e:
            return {"error": str(e)}

    @staticmethod
    def run_sast(root_dir: str, category: Optional[str] = None) -> List[Dict[str, Any]]:
        try:
            from agents.dast import code_agent
            findings = []
            categories = [category] if category else list(code_agent.AGENT_LABELS.keys())
            for cat in categories:
                cat_findings = code_agent.scan_category(cat, root_dir)
                findings.extend(cat_findings)
            return findings
        except Exception as e:
            return [{"error": str(e)}]

    @staticmethod
    def verify_fix(file_path: str, finding: Dict[str, Any], root_dir: Optional[str] = None) -> Dict[str, Any]:
        try:
            from agents.dast import remediation_engine
            return remediation_engine.verify_fix_in_file(file_path, finding, root_dir)
        except Exception as e:
            return {"verified": False, "status": "ERROR", "message": str(e)}

    @staticmethod
    def get_project_history(project_id: str) -> List[Dict[str, Any]]:
        try:
            from agents.dast import remediation_engine
            return remediation_engine.get_project_remediation_history(project_id)
        except Exception:
            return []
