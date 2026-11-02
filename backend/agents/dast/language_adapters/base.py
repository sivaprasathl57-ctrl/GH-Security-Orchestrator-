"""
CYVERION 2.0 — Base Language Adapter Interface & Registry
Provides an extensible adapter architecture for static code analysis,
structural AST inspection, pattern matching, taint tracing, and syntax validation
across all supported programming languages.
"""
from __future__ import annotations

import os
import re
import hashlib
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional, Set, Tuple


class LanguageFinding:
    """Standardized 15-Attribute Vulnerability Finding in CYVERION 2.0."""
    
    LIFECYCLE_STATES = {
        "New",
        "Confirmed",
        "False Positive",
        "Accepted Risk",
        "Fix Proposed",
        "Fix Applied",
        "Verification Pending",
        "Resolved",
        "Reopened",
    }

    def __init__(
        self,
        finding_id: str,
        title: str,
        cwe: str,
        severity: str,
        confidence: float,
        file_path: str,
        line_start: int,
        line_end: int,
        vulnerable_code: str,
        technical_explanation: str,
        root_cause: str,
        attack_scenario: str,
        security_impact: str,
        evidence: Dict[str, Any] | str,
        recommended_remediation: str,
        verification_procedure: str,
        status: str = "New",
        suggested_fix: Optional[str] = None,
        language: str = "Unknown",
        category: str = "general",
        cvss_score: Optional[float] = None,
        cvss_vector: Optional[str] = None,
    ):
        if status not in self.LIFECYCLE_STATES:
            status = "New"

        self.finding_id = finding_id
        self.title = title
        self.cwe = cwe
        self.severity = severity.upper()
        self.confidence = round(float(confidence), 2)
        self.file_path = file_path.replace("\\", "/")
        self.line_start = int(line_start)
        self.line_end = int(line_end)
        self.vulnerable_code = vulnerable_code
        self.technical_explanation = technical_explanation
        self.root_cause = root_cause
        self.attack_scenario = attack_scenario
        self.security_impact = security_impact
        self.evidence = evidence if isinstance(evidence, dict) else {"code_snippet": str(evidence)}
        self.recommended_remediation = recommended_remediation
        self.verification_procedure = verification_procedure
        self.status = status
        self.suggested_fix = suggested_fix
        self.language = language
        self.category = category
        self.cvss_score = cvss_score or self._default_cvss(self.severity)
        self.cvss_vector = cvss_vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.fingerprint = self.compute_fingerprint()

    @staticmethod
    def _default_cvss(severity: str) -> float:
        sev = severity.upper()
        if sev == "CRITICAL":
            return 9.8
        if sev == "HIGH":
            return 8.2
        if sev == "MEDIUM":
            return 5.5
        if sev == "LOW":
            return 3.1
        return 0.0

    def compute_fingerprint(self) -> str:
        """Computes a stable, resilient SHA-256 fingerprint."""
        norm_path = self.file_path.strip("/").lower()
        norm_cwe = self.cwe.strip().upper()
        norm_cat = self.category.strip().lower()
        cleaned_snippet = re.sub(r"\s+", " ", self.vulnerable_code.strip())
        raw = f"{norm_path}|{norm_cwe}|{norm_cat}|{cleaned_snippet}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.finding_id,
            "finding_id": self.finding_id,
            "title": self.title,
            "cwe": self.cwe,
            "severity": self.severity,
            "confidence": self.confidence,
            "file_path": self.file_path,
            "line": self.line_start,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "code_snippet": self.vulnerable_code,
            "technical_explanation": self.technical_explanation,
            "root_cause": self.root_cause,
            "attack_scenario": self.attack_scenario,
            "security_impact": self.security_impact,
            "evidence": self.evidence,
            "recommendation": self.recommended_remediation,
            "recommended_remediation": self.recommended_remediation,
            "verification_procedure": self.verification_procedure,
            "status": self.status,
            "lifecycle": self.status,
            "suggested_fix": self.suggested_fix,
            "language": self.language,
            "category": self.category,
            "agent": self.category,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "fingerprint": self.fingerprint,
            "finding_type": "source_code",
            "is_fixed": self.status == "Resolved",
            "is_false_positive": self.status == "False Positive",
            "is_regressed": self.status == "Reopened",
        }


class BaseLanguageAdapter(ABC):
    """Abstract Base Class for all language-specific security adapters."""

    def __init__(self, language_name: str, extensions: Set[str]):
        self.language_name = language_name
        self.extensions = {ext.lower() for ext in extensions}

    def can_handle(self, file_path: str) -> bool:
        """Determines if this adapter handles the specified file extension."""
        _, ext = os.path.splitext(file_path)
        return ext.lower() in self.extensions

    @abstractmethod
    def scan_file(
        self,
        rel_path: str,
        content: str,
        category_filter: Optional[str] = None
    ) -> List[LanguageFinding]:
        """Scans source content and returns normalized findings."""
        pass

    @abstractmethod
    def validate_syntax(self, content: str) -> Tuple[bool, Optional[str]]:
        """Validates that modified code has correct syntax for this language."""
        pass

    def extract_surrounding_context(
        self,
        lines: List[str],
        target_line: int,
        window: int = 5
    ) -> Tuple[int, int, str]:
        """Extracts context lines around a target line (1-indexed)."""
        idx = max(0, target_line - 1)
        start = max(0, idx - window)
        end = min(len(lines), idx + window + 1)
        snippet = "".join(lines[start:end])
        return start + 1, end, snippet


class AdapterRegistry:
    """Central registry and dispatcher for language-specific adapters."""

    def __init__(self):
        self._adapters: List[BaseLanguageAdapter] = []

    def register(self, adapter: BaseLanguageAdapter) -> None:
        self._adapters.append(adapter)

    def get_adapter_for_file(self, file_path: str) -> Optional[BaseLanguageAdapter]:
        for adapter in self._adapters:
            if adapter.can_handle(file_path):
                return adapter
        return None

    def get_all_adapters(self) -> List[BaseLanguageAdapter]:
        return list(self._adapters)

    def scan_file(
        self,
        rel_path: str,
        content: str,
        category_filter: Optional[str] = None
    ) -> List[LanguageFinding]:
        adapter = self.get_adapter_for_file(rel_path)
        if adapter:
            return adapter.scan_file(rel_path, content, category_filter)
        return []

    def validate_syntax(self, file_path: str, content: str) -> Tuple[bool, Optional[str]]:
        adapter = self.get_adapter_for_file(file_path)
        if adapter:
            return adapter.validate_syntax(content)
        return True, None
