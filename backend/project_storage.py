"""
CYVERION 2.0 — Project Workspace & File Storage Manager
Implements enterprise project storage hierarchy:
CYVERION_STORAGE/
    projects/
        {project_id}/
            ├── original/       # Untouched original upload
            ├── working/        # Working copy receiving verified fixes
            ├── backups/        # Pre-fix file snapshots with timestamps
            ├── patches/        # Unified diff / patch files
            ├── reports/        # Scan & verification reports
            ├── scan_history/   # Persistent scan records & hashes
            ├── metadata/       # Project metadata, framework, languages
            └── verification/   # Verification execution logs
"""
from __future__ import annotations

import os
import re
import shutil
import hashlib
import time
import json
import difflib
from typing import Dict, List, Any, Optional, Tuple

from agents.dast.language_adapters import GLOBAL_ADAPTER_REGISTRY

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CYVERION_STORAGE_ROOT = os.getenv("CYVERION_STORAGE", os.path.join(BASE_DIR, "cyverion_storage"))


class ProjectStorageManager:

    def __init__(self, storage_root: str = CYVERION_STORAGE_ROOT):
        self.storage_root = os.path.abspath(storage_root)
        self.projects_dir = os.path.join(self.storage_root, "projects")
        os.makedirs(self.projects_dir, exist_ok=True)

    def get_project_dir(self, project_id: str) -> str:
        safe_id = "".join(c for c in project_id if c.isalnum() or c in ("-", "_"))
        return os.path.join(self.projects_dir, safe_id)

    def get_subdirs(self, project_id: str) -> Dict[str, str]:
        pdir = self.get_project_dir(project_id)
        subdirs = {
            "root": pdir,
            "original": os.path.join(pdir, "original"),
            "working": os.path.join(pdir, "working"),
            "backups": os.path.join(pdir, "backups"),
            "patches": os.path.join(pdir, "patches"),
            "reports": os.path.join(pdir, "reports"),
            "scan_history": os.path.join(pdir, "scan_history"),
            "metadata": os.path.join(pdir, "metadata"),
            "verification": os.path.join(pdir, "verification"),
        }
        for d in subdirs.values():
            os.makedirs(d, exist_ok=True)
        return subdirs

    def is_safe_rel_path(self, rel_path: str) -> bool:
        """Guards against ZipSlip and path traversal vulnerabilities."""
        normalized = os.path.normpath(rel_path.replace("\\", "/")).lstrip("/")
        if normalized.startswith("..") or "/../" in f"/{normalized}/":
            return False
        return True

    def compute_file_hash(self, file_path: str) -> str:
        """Computes SHA-256 hash of a single file."""
        if not os.path.isfile(file_path):
            return ""
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()

    def compute_tree_hash(self, directory: str) -> Tuple[str, int, Dict[str, str]]:
        """
        Computes deterministic SHA-256 tree hash over all files in a directory.
        Returns: (tree_hash, total_files, file_hash_map)
        """
        if not os.path.isdir(directory):
            return "", 0, {}

        file_hashes: Dict[str, str] = {}
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules", "venv", ".venv")]
            for f in sorted(files):
                full_path = os.path.join(root, f)
                rel_path = os.path.relpath(full_path, directory).replace("\\", "/")
                file_hashes[rel_path] = self.compute_file_hash(full_path)

        tree_hasher = hashlib.sha256()
        for rel_path in sorted(file_hashes.keys()):
            tree_hasher.update(f"{rel_path}:{file_hashes[rel_path]}\n".encode("utf-8"))

        return tree_hasher.hexdigest(), len(file_hashes), file_hashes

    def stage_uploaded_project(
        self,
        project_id: str,
        files_data: List[Tuple[str, bytes]],
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Stages newly uploaded files into both `original/` and `working/`.
        Validates paths against ZipSlip, records initial tree hash and metadata.
        """
        paths = self.get_subdirs(project_id)
        written_files = []

        for rel_path, content in files_data:
            if not self.is_safe_rel_path(rel_path):
                raise ValueError(f"Unsafe path detected (Path Traversal attempt): {rel_path}")

            norm_rel = os.path.normpath(rel_path.replace("\\", "/")).lstrip("/")
            # Write to original
            orig_dest = os.path.join(paths["original"], norm_rel)
            os.makedirs(os.path.dirname(orig_dest), exist_ok=True)
            with open(orig_dest, "wb") as f:
                f.write(content)

            # Write to working copy
            work_dest = os.path.join(paths["working"], norm_rel)
            os.makedirs(os.path.dirname(work_dest), exist_ok=True)
            with open(work_dest, "wb") as f:
                f.write(content)

            written_files.append(norm_rel)

        tree_hash, total_files, file_map = self.compute_tree_hash(paths["working"])

        meta_record = {
            "project_id": project_id,
            "created_at": time.time(),
            "total_files": total_files,
            "initial_tree_hash": tree_hash,
            "current_tree_hash": tree_hash,
            "file_map": file_map,
            "custom_metadata": metadata or {},
        }

        with open(os.path.join(paths["metadata"], "project.json"), "w", encoding="utf-8") as f:
            json.dump(meta_record, f, indent=2)

        return {
            "project_id": project_id,
            "storage_paths": paths,
            "total_files": total_files,
            "tree_hash": tree_hash,
            "working_dir": paths["working"],
            "original_dir": paths["original"]
        }

    def create_file_backup(self, project_id: str, rel_path: str) -> Tuple[str, str]:
        """
        Creates a timestamped snapshot of a working file in `backups/`.
        Returns: (backup_full_path, original_file_hash)
        """
        paths = self.get_subdirs(project_id)
        working_file = os.path.join(paths["working"], rel_path)
        if not os.path.exists(working_file):
            raise FileNotFoundError(f"File not found in working copy: {rel_path}")

        orig_hash = self.compute_file_hash(working_file)
        ts = int(time.time() * 1000)
        safe_name = rel_path.replace("/", "_").replace("\\", "_")
        backup_name = f"{ts}_{safe_name}.bak"
        backup_path = os.path.join(paths["backups"], backup_name)

        shutil.copy2(working_file, backup_path)
        return backup_path, orig_hash

    def rollback_file(self, project_id: str, rel_path: str, backup_path: str) -> bool:
        """Restores a working copy file from its backup snapshot."""
        paths = self.get_subdirs(project_id)
        working_file = os.path.join(paths["working"], rel_path)
        if os.path.exists(backup_path):
            shutil.copy2(backup_path, working_file)
            return True
        return False

    def generate_and_save_patch(
        self,
        project_id: str,
        finding_id: str,
        rel_path: str,
        original_code: str,
        modified_code: str
    ) -> str:
        """Generates a unified diff patch and saves it to `patches/`."""
        paths = self.get_subdirs(project_id)
        orig_lines = original_code.splitlines(keepends=True)
        mod_lines = modified_code.splitlines(keepends=True)

        diff = difflib.unified_diff(
            orig_lines,
            mod_lines,
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            lineterm=""
        )
        patch_text = "\n".join(list(diff))

        ts = int(time.time() * 1000)
        clean_fid = "".join(c for c in finding_id if c.isalnum() or c in ("-", "_"))
        patch_filename = f"{ts}_{clean_fid}.patch"
        patch_path = os.path.join(paths["patches"], patch_filename)

        with open(patch_path, "w", encoding="utf-8") as f:
            f.write(patch_text)

        return patch_path

    def locate_vulnerable_target_line(
        self,
        lines: List[str],
        line_no: int,
        evidence_snippet: Optional[str] = None,
        finding: Optional[Dict[str, Any]] = None
    ) -> int:
        """
        Locates the exact target line index (0-based) in a file with multi-stage accuracy:
        1. Direct match: If lines[line_no - 1] contains evidence_snippet.
        2. Local neighbourhood search: +/- 10 lines from line_no for shifted line offsets.
        3. Global search: Exact snippet match across entire file.
        4. Semantic anchors: Matching rule/agent signatures.
        5. Fallback: line_no - 1 if within range.
        """
        if not lines:
            return -1

        clean_ev = (evidence_snippet or "").strip()

        # 1. Exact or partial match at reported line_no
        if 1 <= line_no <= len(lines):
            orig = lines[line_no - 1].strip()
            if clean_ev and (clean_ev in orig or orig in clean_ev):
                return line_no - 1
            if finding:
                rule_id = str(finding.get("rule_id", "")).upper()
                if ("SQL" in rule_id and ".execute" in orig) or \
                   ("SECRET" in rule_id and ("=" in orig and ("KEY" in orig.upper() or "SECRET" in orig.upper()))) or \
                   ("MISCONFIG" in rule_id and "debug" in orig.lower()) or \
                   ("CMDI" in rule_id and ("subprocess" in orig or "os.system" in orig)):
                    return line_no - 1

        # 2. Local neighbourhood scan (+/- 10 lines)
        if clean_ev and 1 <= line_no <= len(lines):
            start = max(0, line_no - 11)
            end = min(len(lines), line_no + 10)
            for idx in range(start, end):
                l_strip = lines[idx].strip()
                if clean_ev in l_strip or l_strip in clean_ev:
                    return idx

        # 3. Full file scan for clean_ev
        if clean_ev and len(clean_ev) >= 6:
            for idx, l in enumerate(lines):
                l_strip = l.strip()
                if clean_ev in l_strip or l_strip in clean_ev:
                    return idx

        # 4. Finding-specific semantic anchor scan
        if finding:
            rule_id = str(finding.get("rule_id", "")).upper()
            for idx, l in enumerate(lines):
                l_strip = l.strip()
                if "SQL" in rule_id and (".execute(" in l_strip) and ("f\"" in l_strip or "f'" in l_strip or "%" in l_strip or "+" in l_strip):
                    return idx
                if "SECRET" in rule_id and ("API_KEY" in l_strip or "SECRET_KEY" in l_strip) and ("sk-" in l_strip or "secret" in l_strip.lower()):
                    return idx
                if "MISCONFIG" in rule_id and ("debug=True" in l_strip or "DEBUG = True" in l_strip):
                    return idx
                if "CMDI" in rule_id and ("shell=True" in l_strip or "os.system(" in l_strip):
                    return idx

        # 5. Fallback
        if 1 <= line_no <= len(lines):
            return line_no - 1

        return 0

    def apply_verified_fix(
        self,
        project_id: str,
        rel_path: str,
        line_no: int,
        suggested_fix: str,
        finding: Optional[Dict[str, Any]] = None,
        evidence_snippet: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Executes verified, transactional in-place source modification:
        1. Backs up working file in `backups/`.
        2. Records pre-modification SHA-256 hash.
        3. Applies modification to `working/`.
        4. Validates syntax via language adapter.
        5. If syntax fails -> AUTOMATIC ROLLBACK.
        6. Generates patch file in `patches/`.
        7. Computes post-modification SHA-256 hash.
        8. Runs targeted rule verification.
        """
        paths = self.get_subdirs(project_id)
        working_file = os.path.join(paths["working"], rel_path)
        if not os.path.exists(working_file):
            return {
                "success": False,
                "verified": False,
                "error": f"File {rel_path} does not exist in working directory."
            }

        # 1 & 2: Backup and record pre-hash
        backup_path, orig_hash = self.create_file_backup(project_id, rel_path)

        with open(working_file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        target_idx = self.locate_vulnerable_target_line(lines, line_no, evidence_snippet, finding)
        if target_idx < 0 or target_idx >= len(lines):
            target_idx = line_no - 1 if (1 <= line_no <= len(lines)) else 0

        orig_line = lines[target_idx] if 0 <= target_idx < len(lines) else ""
        leading_ws = orig_line[:len(orig_line) - len(orig_line.lstrip())]

        fix_lines = []
        for l in suggested_fix.splitlines():
            if l.strip() and not l.startswith(" ") and not l.startswith("\t"):
                l = leading_ws + l
            fix_lines.append(l + "\n")

        candidate_lines = list(lines)
        if 0 <= target_idx < len(lines):
            candidate_lines[target_idx : target_idx + 1] = fix_lines
        else:
            candidate_lines.extend(fix_lines)

        new_content = "".join(candidate_lines)

        # 4. Multi-Language Syntax Validation
        is_valid, syn_err = GLOBAL_ADAPTER_REGISTRY.validate_syntax(rel_path, new_content)
        if not is_valid:
            # 5. AUTOMATIC ROLLBACK
            self.rollback_file(project_id, rel_path, backup_path)
            return {
                "success": False,
                "verified": False,
                "rolled_back": True,
                "error": f"Syntax validation failed ({syn_err}). Automatic rollback restored original file.",
                "original_hash": orig_hash,
                "backup_path": backup_path
            }

        # Write validated code
        with open(working_file, "w", encoding="utf-8") as f:
            f.write(new_content)

        new_hash = self.compute_file_hash(working_file)
        if new_hash == orig_hash:
            return {
                "success": False,
                "verified": False,
                "error": "File was not modified by the proposed fix."
            }

        # 6. Generate unified diff patch
        patch_path = self.generate_and_save_patch(
            project_id=project_id,
            finding_id=finding.get("id", "VULN") if finding else "VULN",
            rel_path=rel_path,
            original_code="".join(lines),
            modified_code=new_content
        )

        # 8. Targeted Verification
        from agents.dast import remediation_engine
        finding_dict = finding or {"file_path": rel_path, "line": line_no}
        verification_result = remediation_engine.verify_fix_in_file(working_file, finding_dict)

        # Update metadata current tree hash
        new_tree_hash, _, _ = self.compute_tree_hash(paths["working"])

        return {
            "success": True,
            "verified": verification_result.get("verified", False),
            "status": "Resolved" if verification_result.get("verified") else "Fix Applied",
            "verification_message": verification_result.get("message", ""),
            "original_hash": orig_hash,
            "modified_hash": new_hash,
            "backup_path": backup_path,
            "patch_path": patch_path,
            "new_tree_hash": new_tree_hash,
        }


STORAGE_MANAGER = ProjectStorageManager()
