"""
Automated Test Suite for CYVERION 2.0 — Phase 3: AI Auto-Fix & Safe Workspace
Verifies:
- Project Workspace Directory Hierarchy
- ZipSlip & Path Traversal Guard
- Pre-Fix File Backup Creation
- Unified Diff Patch Generation
- Syntax Validation Failure & Automatic Rollback
- Working Copy Hash Tracking
"""
import os
import shutil
import unittest
from project_storage import STORAGE_MANAGER


class TestPhase3AutoFixWorkspace(unittest.TestCase):

    def setUp(self):
        self.project_id = "test_proj_p3"
        self.pdir = STORAGE_MANAGER.get_project_dir(self.project_id)
        if os.path.exists(self.pdir):
            shutil.rmtree(self.pdir)

    def tearDown(self):
        if os.path.exists(self.pdir):
            shutil.rmtree(self.pdir)

    def test_project_workspace_staging_and_hierarchy(self):
        """Verify that uploaded files are staged into original and working with tree hash."""
        files = [
            ("main.py", b"import os\nos.system('ls')\n"),
            ("utils/helper.py", b"def add(a, b):\n    return a + b\n")
        ]
        result = STORAGE_MANAGER.stage_uploaded_project(self.project_id, files)
        
        self.assertEqual(result["total_files"], 2)
        self.assertTrue(len(result["tree_hash"]) == 64)
        
        paths = result["storage_paths"]
        self.assertTrue(os.path.exists(paths["original"]))
        self.assertTrue(os.path.exists(paths["working"]))
        self.assertTrue(os.path.exists(paths["backups"]))
        self.assertTrue(os.path.exists(paths["patches"]))
        self.assertTrue(os.path.exists(paths["reports"]))
        self.assertTrue(os.path.exists(paths["metadata"]))

        # Verify files exist in both original and working
        self.assertTrue(os.path.isfile(os.path.join(paths["original"], "main.py")))
        self.assertTrue(os.path.isfile(os.path.join(paths["working"], "main.py")))

    def test_zipslip_traversal_rejection(self):
        """Verify that malicious path traversal attempts are rejected."""
        malicious_files = [
            ("../../../etc/passwd", b"root:x:0:0::/root:/bin/bash\n")
        ]
        with self.assertRaises(ValueError):
            STORAGE_MANAGER.stage_uploaded_project(self.project_id, malicious_files)

    def test_verified_fix_application_with_backup_and_patch(self):
        """Verify that applying a valid fix creates a backup, generates a patch, and updates hash."""
        files = [
            ("vuln.py", b"import os\nos.system(cmd)\n")
        ]
        STORAGE_MANAGER.stage_uploaded_project(self.project_id, files)
        paths = STORAGE_MANAGER.get_subdirs(self.project_id)

        finding = {
            "id": "VULN-CMDI-1",
            "file_path": "vuln.py",
            "line": 2,
            "rule_id": "CODE-CMDI-001"
        }
        suggested_fix = "import subprocess\nsubprocess.run(shlex.split(cmd), shell=False)"

        res = STORAGE_MANAGER.apply_verified_fix(
            project_id=self.project_id,
            rel_path="vuln.py",
            line_no=2,
            suggested_fix=suggested_fix,
            finding=finding
        )

        self.assertTrue(res["success"])
        self.assertNotEqual(res["original_hash"], res["modified_hash"])
        
        # Verify backup exists
        self.assertTrue(os.path.isfile(res["backup_path"]))
        # Verify patch exists
        self.assertTrue(os.path.isfile(res["patch_path"]))
        
        # Verify working file contains fix
        working_file = os.path.join(paths["working"], "vuln.py")
        with open(working_file, "r") as f:
            content = f.read()
        self.assertIn("subprocess.run", content)

        # Verify original file remains untouched
        orig_file = os.path.join(paths["original"], "vuln.py")
        with open(orig_file, "r") as f:
            orig_content = f.read()
        self.assertIn("os.system", orig_content)

    def test_automatic_rollback_on_syntax_error(self):
        """Verify that if a suggested fix introduces a syntax error, it automatically rolls back."""
        files = [
            ("calc.py", b"def calculate():\n    return 100\n")
        ]
        STORAGE_MANAGER.stage_uploaded_project(self.project_id, files)
        paths = STORAGE_MANAGER.get_subdirs(self.project_id)
        working_file = os.path.join(paths["working"], "calc.py")
        orig_hash = STORAGE_MANAGER.compute_file_hash(working_file)

        # Broken syntax fix
        broken_fix = "def broken_syntax(\n"

        res = STORAGE_MANAGER.apply_verified_fix(
            project_id=self.project_id,
            rel_path="calc.py",
            line_no=1,
            suggested_fix=broken_fix
        )

        self.assertFalse(res["success"])
        self.assertTrue(res.get("rolled_back"))
        self.assertIn("Syntax validation failed", res["error"])

        # Assert file was restored to original content and hash
        current_hash = STORAGE_MANAGER.compute_file_hash(working_file)
        self.assertEqual(orig_hash, current_hash)
        with open(working_file, "r") as f:
            content = f.read()
        self.assertIn("def calculate():", content)
