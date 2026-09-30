"""
CYVERION Security AI — Fast Intent Router
Routes requests dynamically to optimize latency and analytical depth:
- FAST: Conceptual queries, CWE definitions, OWASP taxonomy, CVSS scoring (instant return)
- CONTEXT: Code exploration enriched with project structure, AST symbols, and file dependencies
- DEEP_SECURITY_ANALYSIS: Full multi-agent inspection, AST taint flow, secret scanning, RAG knowledge
- FIX: Surgical patch synthesis, user constraint enforcement, syntax checking, and verification strategy
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Any, Dict, List, Optional


class ExecutionPath(str, Enum):
    FAST = "FAST"
    CONTEXT = "CONTEXT"
    DEEP_SECURITY_ANALYSIS = "DEEP_SECURITY_ANALYSIS"
    FIX = "FIX"


class CyverionIntentRouter:
    """Classifies user intent and orchestrates the optimal execution path."""

    @staticmethod
    def classify_intent(user_prompt: str, finding: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        prompt = (user_prompt or "").strip().lower()
        
        # 1. FIX Path: User asks for patch, remediation, fix, secure rewrite, or constraint adaptation
        if any(w in prompt for w in ["fix", "patch", "remediate", "suggest code", "secure code", "rewrite", "alternative", "constraint", "don't modify", "keep api", "preserve"]):
            return {
                "path": ExecutionPath.FIX,
                "confidence": 0.98,
                "requires_tools": ["generate_patch", "verify_fix"],
                "description": "Surgical patch synthesis and verification pipeline"
            }

        # 2. DEEP_SECURITY_ANALYSIS Path: Full vulnerability audit, scanning, taint flow, verification
        if any(w in prompt for w in ["scan", "audit", "deep analysis", "taint", "flow", "exploit", "full check", "verify vulnerability"]):
            return {
                "path": ExecutionPath.DEEP_SECURITY_ANALYSIS,
                "confidence": 0.95,
                "requires_tools": ["run_sast", "trace_data_flow", "run_dependency_scan"],
                "description": "Deep AST taint tracking, vulnerability evidence analysis, and RAG retrieval"
            }

        # 3. FAST Path: Explaining concepts, CWE lookup, OWASP theory, CVSS, simple definitions
        fast_keywords = ["what is", "define", "cwe-", "owasp", "cvss", "difference between", "how does", "why is", "risk profile", "simple terms", "explain"]
        if any(k in prompt for k in fast_keywords) and not any(k in prompt for k in ["my code", "this file", "in project", "patch"]):
            return {
                "path": ExecutionPath.FAST,
                "confidence": 0.96,
                "requires_tools": ["security_rag"],
                "description": "Direct security knowledge base & concept lookup"
            }

        # 4. CONTEXT Path: Project-specific questions, file search, function inspection
        return {
            "path": ExecutionPath.CONTEXT,
            "confidence": 0.90,
            "requires_tools": ["search_code", "find_function", "get_project_context"],
            "description": "Project context-enriched code analysis"
        }
