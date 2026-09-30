"""
CYVERION Security Agent — Autonomous Security Reasoning Loop
Implements the 11-step autonomous intelligence loop:
1. Identify framework & project context
2. Find authentication & trust boundaries
3. Identify external inputs (sources)
4. Locate sensitive execution sinks
5. Run targeted AST & taint flow analysis
6. Retrieve relevant CWE & OWASP security knowledge
7. Reason about vulnerability evidence
8. Apply user conversational constraints
9. Synthesize context-aware minimal patch
10. Verify patch syntax & rule satisfaction
11. Record in persistent project security history
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from .model_interface import REGISTRY
from .intent_router import CyverionIntentRouter, ExecutionPath
from .agent_tools import CyverionSecurityTools
from .code_graph import PROJECT_CONTEXT_ENGINE
from ..rag.security_rag import SECURITY_RAG


class CyverionSecurityAgent:
    """Autonomous agent that orchestrates reasoning, tools, and remediation."""

    def __init__(self):
        self.model = REGISTRY.get_active_model()

    def process_query(
        self,
        finding: Dict[str, Any],
        user_prompt: str,
        root_dir: Optional[str] = None,
        project_id: str = "default_project",
        user_constraints: Optional[List[str]] = None,
        history: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Execute the autonomous security loop."""
        start_time = time.time()
        
        # 1. Intent Classification
        intent = CyverionIntentRouter.classify_intent(user_prompt, finding)
        
        # 2. Retrieve Security RAG Knowledge
        cwe = finding.get("cwe") or ""
        rag_context = SECURITY_RAG.retrieve(
            query=f"{finding.get('title', '')} {user_prompt}",
            cwe=cwe,
            language=finding.get("language")
        )

        # 3. Project Context
        project_ctx = None
        if root_dir:
            project_ctx = PROJECT_CONTEXT_ENGINE.build_project_graph(root_dir)

        # 4. Reason with Model
        reasoning_result = self.model.reason_security_finding(
            finding=finding,
            user_prompt=user_prompt,
            project_context=project_ctx,
            rag_context=rag_context,
            user_constraints=user_constraints,
            history=history
        )

        # 5. Extract patch if synthesized
        patch = reasoning_result.get("patch")
        
        duration = time.time() - start_time
        return {
            "response": reasoning_result["text"],
            "patch": patch,
            "intent": intent,
            "rag_context": rag_context,
            "duration_seconds": round(duration, 3),
            "model_version": reasoning_result.get("model_version", "CYVERION-SEC-1.0")
        }


# Global singleton agent
SECURITY_AGENT = CyverionSecurityAgent()
