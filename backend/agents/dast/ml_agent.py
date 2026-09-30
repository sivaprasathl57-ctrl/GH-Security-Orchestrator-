"""
Module 2 — AI Source-Code Agent (trained ML model)

This bridges the project's own trained model
(backend/ml/models/code_security_model.pkl) and its rule set
(backend/ml/analyzer/security_rules.py) — previously only runnable from
PowerShell via source_code_analyzer.py — into the same upload-a-folder
scan pipeline used by code_agent.py.

Findings are emitted in the exact shape the rest of Module 2 already
understands (file_path, line, severity, cwe, suggested_fix, finding_type
"source_code", ...) so they show up in the existing right-side panel,
participate in "Fix" / "Fix All", the AI chat assistant, and the
"download fixed project" zip — no separate UI path required.
"""
from __future__ import annotations

import os

MAX_FILE_BYTES = 1_500_000
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "myenv", "__pycache__", "dist", "build", ".next", "vendor"}
SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php",
    ".c", ".cpp", ".h", ".cs", ".go", ".rb", ".sql", ".html",
}

AGENT_KEY = "ml_ai"
AGENT_LABEL = "AI Source-Code Analyzer (Trained Model)"

# Map each rule-based finding "type" to a CWE + stable rule id so it fits
# the same schema the regex-based code_agent findings use.
TYPE_META = {
    "SQL Injection": ("CWE-89", "ML-SQLI-001"),
    "Possible Unsafe SQL Execution": ("CWE-89", "ML-SQLI-002"),
    "Hardcoded Secret": ("CWE-798", "ML-SECRET-001"),
    "Possible Command Injection": ("CWE-78", "ML-CMDI-001"),
    "Possible Path Traversal": ("CWE-22", "ML-PATH-001"),
}

_model = None
_model_load_attempted = False
_model_load_error = None


def _load_model():
    """Lazily load the trained pkl model. Never raises — scanning still
    works from security_rules.py alone if the model/sklearn is unavailable."""
    global _model, _model_load_attempted, _model_load_error
    if _model_load_attempted:
        return _model
    _model_load_attempted = True
    try:
        import joblib
        ml_folder = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "ml")
        model_path = os.path.join(ml_folder, "models", "code_security_model.pkl")
        if os.path.exists(model_path):
            _model = joblib.load(model_path)
        else:
            _model_load_error = f"Model file not found at {model_path}"
    except Exception as e:
        _model_load_error = str(e)
        _model = None
    return _model


def _rules_module():
    try:
        from backend.ml.analyzer.security_rules import analyze_security_rules
    except ModuleNotFoundError:
        from ml.analyzer.security_rules import analyze_security_rules
    return analyze_security_rules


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


def scan_directory(root_dir: str) -> list:
    """Scan every supported source file under root_dir using the trained
    ML model + the security-rules engine, and return Module-2-shaped
    findings (same schema code_agent.py produces)."""
    analyze_security_rules = _rules_module()
    model = _load_model()

    all_findings = []

    for fpath, rel_path in _walk_files(root_dir):
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                source_code = fh.read()
        except OSError:
            continue

        if not source_code.strip():
            continue

        # ---- 1. Rule-based findings from the trained analyzer's rule set ----
        try:
            rule_findings = analyze_security_rules(source_code)
        except Exception:
            rule_findings = []

        for rf in rule_findings:
            cwe, rule_id = TYPE_META.get(rf.get("type", ""), ("CWE-1035", "ML-GENERIC-001"))
            all_findings.append({
                "rule_id": rule_id,
                "agent": AGENT_KEY,
                "agent_label": AGENT_LABEL,
                "cwe": cwe,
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

        # ---- 2. Whole-file ML model classification (supplementary signal) ----
        if model is not None:
            try:
                prediction = str(model.predict([source_code])[0])
                if hasattr(model, "predict_proba"):
                    confidence = float(max(model.predict_proba([source_code])[0]) * 100)
                else:
                    confidence = 0.0
            except Exception:
                prediction, confidence = None, 0.0

            VULN_CLASS_META = {
                "sql_injection": ("CWE-89", "SQL Injection"),
                "xss": ("CWE-79", "Cross-Site Scripting (XSS)"),
                "command_injection": ("CWE-78", "Command Injection / RCE"),
                "path_traversal": ("CWE-22", "Path Traversal / LFI"),
                "auth_vulnerability": ("CWE-287", "Authentication & Authorization Flaw"),
                "idor": ("CWE-639", "Insecure Direct Object Reference (IDOR)"),
                "csrf": ("CWE-352", "Cross-Site Request Forgery (CSRF)"),
                "ssrf_upload": ("CWE-918", "SSRF / Unrestricted File Upload"),
                "security_misconfig": ("CWE-16", "Security Misconfiguration"),
                "insecure_crypto_secret": ("CWE-798", "Hardcoded Secret / Cryptographic Flaw"),
                "security_issue": ("CWE-1035", "Security Vulnerability"),
            }

            if prediction in VULN_CLASS_META and prediction != "secure_code":
                already_flagged = any(f["file_path"] == rel_path for f in all_findings)
                # Only surface the model's own opinion as a separate finding
                # when the rule engine didn't already flag this file, to
                # avoid duplicate noise for the same file.
                if not already_flagged:
                    cwe, vuln_name = VULN_CLASS_META[prediction]
                    all_findings.append({
                        "rule_id": f"ML-MODEL-{prediction.upper()[:8]}",
                        "agent": AGENT_KEY,
                        "agent_label": AGENT_LABEL,
                        "cwe": cwe,
                        "title": f"AI Model Detected: {vuln_name}",
                        "severity": "high" if confidence >= 75 else "medium",
                        "description": (
                            f"The trained offline ML model classified this file as '{vuln_name}' ({prediction}) "
                            f"with {confidence:.1f}% confidence. Automated inspection flagged this component as "
                            f"requiring remediation."
                        ),
                        "recommendation": (
                            f"Enforce defensive validation, avoid unparameterized dynamic sinks, "
                            f"and consult the AI Secure Fix Assistant for automated patches."
                        ),
                        "file_path": rel_path,
                        "line": 1,
                        "param": None,
                        "method": None,
                        "url": None,
                        "evidence": {"ml_prediction": prediction, "ml_confidence": round(confidence, 2)},
                        "finding_type": "source_code",
                    })

    return all_findings
