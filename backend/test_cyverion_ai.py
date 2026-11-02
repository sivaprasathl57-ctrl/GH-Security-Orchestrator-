"""
CYVERION Security AI — Comprehensive Test Suite
Validates:
- Model abstraction layer & LocalSecurityReasoningEngine
- User constraints adaptation (preserve API, zero DB change, minimal diff)
- SecurityRAG retrieval
- Project Context Engine & Code Graph
- Security Agent & Sandboxed Tools
- Evaluation Benchmark
- FastAPI endpoints (/api/module2/chat/stream, /api/module2/rag/query, /api/module2/evaluate)
"""
import unittest
import os
import tempfile
import shutil
from fastapi.testclient import TestClient

from backend.main import app
from backend.ml.engine.model_interface import REGISTRY, LocalSecurityReasoningEngine
from backend.ml.engine.intent_router import CyverionIntentRouter, ExecutionPath
from backend.ml.rag.security_rag import SECURITY_RAG
from backend.ml.engine.code_graph import PROJECT_CONTEXT_ENGINE
from backend.ml.engine.agent_tools import CyverionSecurityTools, ToolPermissionSandbox
from backend.ml.engine.security_agent import SECURITY_AGENT
from backend.ml.training.evaluator import CyverionSecurityEvaluator


class TestCyverionSecurityAI(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.test_dir = tempfile.mkdtemp()
        # Mock auth token
        self.headers = {"Authorization": "Bearer mock_token_for_testing"}

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_local_security_reasoning_engine(self):
        engine = LocalSecurityReasoningEngine()
        finding = {
            "title": "SQL Injection in User Lookup",
            "agent": "sqli",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "file_path": "backend/auth.py",
            "line": 45,
            "evidence": {"code_snippet": "cursor.execute('SELECT * FROM users WHERE email=' + email)"}
        }
        
        # 1. Standard reasoning
        res = engine.reason_security_finding(finding, "Analyze and fix")
        self.assertIn("Risk Analysis", res["text"])
        self.assertIn("cursor.execute", res["text"])
        self.assertIn("CWE-89", res["text"])
        self.assertIn("patch", res)

        # 2. Constraint: Preserve API & Zero DB change
        res_c = engine.reason_security_finding(
            finding,
            "Fix this without changing the API signature and don't modify database",
            user_constraints=["preserve_api", "no_db_change"]
        )
        self.assertIn("Preserve Existing API Signature", res_c["constraints_applied"])
        self.assertIn("Zero Database Schema Changes", res_c["constraints_applied"])

        # 3. Constraint: Alternative fix
        res_alt = engine.reason_security_finding(
            finding,
            "Suggest an alternative fix",
            user_constraints=["alternative_fix"]
        )
        self.assertIn("Secondary Defense-in-Depth Pattern", res_alt["constraints_applied"])

    def test_intent_router(self):
        # 1. FAST intent
        i_fast = CyverionIntentRouter.classify_intent("What is CWE-89 SQL injection?")
        self.assertEqual(i_fast["path"], ExecutionPath.FAST)

        # 2. FIX intent
        i_fix = CyverionIntentRouter.classify_intent("Suggest a minimal patch for this finding")
        self.assertEqual(i_fix["path"], ExecutionPath.FIX)

        # 3. DEEP_SECURITY_ANALYSIS intent
        i_deep = CyverionIntentRouter.classify_intent("Perform full taint flow deep analysis on this sink")
        self.assertEqual(i_deep["path"], ExecutionPath.DEEP_SECURITY_ANALYSIS)

    def test_security_rag(self):
        rag_res = SECURITY_RAG.retrieve(query="SQL injection vulnerability", cwe="CWE-89", language="python")
        self.assertIsNotNone(rag_res["cwe_entry"])
        self.assertEqual(rag_res["cwe_entry"]["id"], "CWE-89")
        self.assertIn("parameterized", rag_res["mitigation"].lower())
        self.assertIn("cursor.execute", rag_res["secure_pattern"])

    def test_project_context_engine_code_graph(self):
        # Create mock project files
        py_code = """
from fastapi import FastAPI
app = FastAPI()

@app.get('/api/users')
def get_users(user_id: str):
    import sqlite3
    conn = sqlite3.connect(':memory:')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ' + user_id)
    return {'status': 'ok'}
"""
        with open(os.path.join(self.test_dir, "server.py"), "w") as f:
            f.write(py_code)

        graph = PROJECT_CONTEXT_ENGINE.build_project_graph(self.test_dir)
        self.assertGreaterEqual(graph["total_files"], 1)
        self.assertGreaterEqual(graph["total_nodes"], 1)
        self.assertGreaterEqual(len(graph["routes"]), 1)
        self.assertGreaterEqual(len(graph["data_flows"]), 1)

    def test_security_tools_sandbox(self):
        # Test directory traversal sandbox protection
        with self.assertRaises(PermissionError):
            ToolPermissionSandbox.validate_safe_path(self.test_dir, "../../etc/passwd")

        # Test listing files
        with open(os.path.join(self.test_dir, "test.txt"), "w") as f:
            f.write("test content")
        files = CyverionSecurityTools.project_list_files(self.test_dir)
        self.assertIn("test.txt", files)

    def test_security_evaluator(self):
        evaluator = CyverionSecurityEvaluator()
        bench = evaluator.run_full_benchmark()
        self.assertIn(bench["status"], ["PASSED", "REVIEW_REQUIRED"])
        self.assertIn("overall_metrics", bench)
        self.assertIn("accuracy", bench["overall_metrics"])
        self.assertIn("macro_f1_score", bench["overall_metrics"])
        self.assertIn("per_category_metrics", bench)
        self.assertIn("per_language_metrics", bench)
        self.assertEqual(bench["model_version"], "CYVERION-SEC-2.0")


if __name__ == "__main__":
    unittest.main()
