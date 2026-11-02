"""
CYVERION Module 2 — Advanced 7-Layer AI Source-Code Agent
Integrates CYVERION 2.0 multi-layer vulnerability detection:
- Layer 1: Static SAST Heuristics
- Layer 2: AST Analysis
- Layer 3: Data Flow & Taint Analysis
- Layer 4: Semantic AI Threat Reasoning (14 Attributes + CVSS 3.1)
- Layer 5: ML-based Classification & Confidence
- Layer 6: Cross-Validation & False Positive Pruning
- Layer 7: Evidence Verification (Confirmed / Probable / Heuristic)
"""
from __future__ import annotations

import os
from typing import List, Dict, Any, Optional

MAX_FILE_BYTES = 1_500_000
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "myenv", "__pycache__", "dist", "build", ".next", "vendor"}
SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php",
    ".c", ".cpp", ".h", ".cs", ".go", ".rb", ".sql", ".html",
}

AGENT_KEY = "ml_ai"
AGENT_LABEL = "CYVERION 2.0 (7-Layer AI SAST Engine)"

_detector = None


def _get_detector():
    global _detector
    if _detector is None:
        try:
            from backend.ml.engine.multi_layer_detector import DETECTOR
            _detector = DETECTOR
        except Exception:
            try:
                from ml.engine.multi_layer_detector import DETECTOR
                _detector = DETECTOR
            except Exception:
                _detector = None
    return _detector


def _walk_files(root_dir: str) -> list:
    files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            ext = os.path.splitext(fname)[1].lower()
            if ext not in SUPPORTED_EXTENSIONS:
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            files.append((fpath, os.path.relpath(fpath, root_dir)))
    return files


def _severity_lower(sev: str) -> str:
    return (sev or "low").strip().lower()


def scan_directory(root_dir: str) -> List[Dict[str, Any]]:
    """Scan every supported source file under root_dir using the 7-Layer Detection Engine."""
    detector = _get_detector()
    all_findings = []

    for fpath, rel_path in _walk_files(root_dir):
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                source_code = fh.read()
        except OSError:
            continue

        if not source_code.strip():
            continue

        # Primary: Execute 7-Layer Detection Engine
        if detector is not None:
            try:
                l7_findings = detector.analyze_source_file(fpath, source_code)
                for f in l7_findings:
                    cat = f.get("category", "vuln")
                    line = f.get("line", 1)
                    rule_id = f"CYV-7L-{cat[:4].upper()}-{line:03d}"
                    all_findings.append({
                        "rule_id": rule_id,
                        "agent": AGENT_KEY,
                        "agent_label": AGENT_LABEL,
                        "cwe": f.get("cwe", "CWE-1035"),
                        "owasp": f.get("owasp", "A00:2021"),
                        "title": f.get("vulnerability_name", "AI Security Finding"),
                        "severity": _severity_lower(f.get("severity", "high")),
                        "description": f.get("technical_explanation", ""),
                        "recommendation": f.get("recommended_solution", ""),
                        "file_path": rel_path,
                        "line": line,
                        "param": None,
                        "method": None,
                        "url": None,
                        "evidence": {
                            "code_snippet": f.get("code_snippet", "")[:300],
                            "root_cause": f.get("root_cause", ""),
                            "exploitability": f.get("exploitability_assessment", ""),
                            "cvss_score": f.get("cvss_score", 7.5),
                            "cvss_vector": f.get("cvss_vector", ""),
                            "confidence_tier": f.get("confidence_tier", "PROBABLE"),
                            "layers_verified": f.get("layers_verified", []),
                            "verification_procedure": f.get("verification_procedure", ""),
                        },
                        "suggested_fix": f.get("secure_replacement_code"),
                        "unified_diff": f.get("unified_diff"),
                        "finding_type": "source_code",
                        "cvss_score": f.get("cvss_score", 7.5),
                        "cvss_vector": f.get("cvss_vector", ""),
                        "confidence_tier": f.get("confidence_tier", "PROBABLE"),
                        "layers_verified": f.get("layers_verified", []),
                        "root_cause": f.get("root_cause", ""),
                    })
                continue
            except Exception as ex:
                print(f"[ml_agent] 7-layer detection error on {fpath}: {ex}")

        # Fallback to security_rules.py if 7-layer detector encounters an issue
        try:
            try:
                from backend.ml.analyzer.security_rules import analyze_security_rules
            except ImportError:
                from ml.analyzer.security_rules import analyze_security_rules
            rule_findings = analyze_security_rules(source_code)
            for rf in rule_findings:
                all_findings.append({
                    "rule_id": "ML-FALLBACK-001",
                    "agent": AGENT_KEY,
                    "agent_label": AGENT_LABEL,
                    "cwe": "CWE-1035",
                    "title": rf.get("type", "AI-Detected Security Pattern"),
                    "severity": _severity_lower(rf.get("severity")),
                    "description": rf.get("message", ""),
                    "recommendation": rf.get("correction", ""),
                    "file_path": rel_path,
                    "line": rf.get("line", 1),
                    "param": None,
                    "method": None,
                    "url": None,
                    "evidence": {"code_snippet": rf.get("code", "")[:300]},
                    "suggested_fix": rf.get("suggested_fix"),
                    "finding_type": "source_code",
                })
        except Exception:
            pass

    return all_findings
