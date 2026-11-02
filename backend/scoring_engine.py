"""
CYVERION 2.0 — Evidence-Based Security Scoring Engine
Implements deterministic, mathematically grounded security scoring and remediation metrics.

Scoring Methodology & Mathematical Formula:
- Base Score = 100
- Severity Deductions:
    * CRITICAL: 25 points each (Immediate compromise, RCE, SQLi, Auth bypass)
    * HIGH:     12 points each (Privilege escalation, stored XSS, SSRF, IDOR)
    * MEDIUM:    5 points each (Reflected XSS, CSRF, sensitive data exposure)
    * LOW:       2 points each (Misconfigurations, missing security headers)
    * INFO:      0 points (Informational telemetry)

- Initial Security Score:
    Score calculated prior to applying verified remediations based on initial findings.
    Initial Score = clamp(0, 100, 100 - sum(initial_severity_deductions))

- Current Security Score:
    Score reflecting the current live state of the codebase. Increases ONLY when
    corresponding fixes pass verification checks.
    Current Score = clamp(0, 100, 100 - sum(active_severity_deductions))

- Remediation Completion Percentage:
    Measures percentage of tracked vulnerabilities that have been successfully resolved.
    Remediation % = (Resolved Findings / (Resolved Findings + Active Findings)) * 100
    * Clearly distinguished from Overall Security Assurance.
"""
from __future__ import annotations

from typing import Dict, List, Any


class SecurityScoringEngine:

    WEIGHTS = {
        "CRITICAL": 25,
        "HIGH": 12,
        "MEDIUM": 5,
        "LOW": 2,
        "INFO": 0,
    }

    @classmethod
    def calculate_score(
        cls,
        findings: List[Dict[str, Any]],
        historical_resolved: List[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Computes evidence-based score breakdown from findings and verified history.
        """
        historical_resolved = historical_resolved or []

        active_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        initial_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        resolved_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        status_counts = {
            "New": 0,
            "Confirmed": 0,
            "False Positive": 0,
            "Accepted Risk": 0,
            "Fix Proposed": 0,
            "Fix Applied": 0,
            "Verification Pending": 0,
            "Resolved": 0,
            "Reopened": 0,
        }

        active_count = 0
        resolved_count = 0
        reopened_count = 0
        fp_count = 0
        accepted_risk_count = 0

        # Account for historical resolved findings
        for res in historical_resolved:
            sev = (res.get("severity") or "MEDIUM").upper()
            initial_sev[sev] = initial_sev.get(sev, 0) + 1
            resolved_sev[sev] = resolved_sev.get(sev, 0) + 1
            resolved_count += 1
            status_counts["Resolved"] += 1

        for f in findings:
            status = f.get("status") or "New"
            sev = (f.get("severity") or "MEDIUM").upper()
            if sev not in cls.WEIGHTS:
                sev = "INFO"

            initial_sev[sev] = initial_sev.get(sev, 0) + 1

            if status in status_counts:
                status_counts[status] += 1

            if status in ("False Positive", "FALSE_POSITIVE") or f.get("is_false_positive"):
                fp_count += 1
                continue

            if status == "Accepted Risk" or f.get("is_accepted_risk"):
                accepted_risk_count += 1
                # Accepted risk remains tracked but is distinguished
                continue

            if status in ("Resolved", "FIXED") or f.get("is_fixed"):
                resolved_count += 1
                resolved_sev[sev] = resolved_sev.get(sev, 0) + 1
                continue

            if status == "Reopened" or f.get("is_regressed"):
                reopened_count += 1

            # Active finding
            active_count += 1
            active_sev[sev] = active_sev.get(sev, 0) + 1

        # Calculate initial score
        init_deduction = sum(initial_sev[s] * cls.WEIGHTS[s] for s in cls.WEIGHTS)
        initial_score = max(0, min(100, 100 - init_deduction))

        # Calculate current score
        active_deduction = sum(active_sev[s] * cls.WEIGHTS[s] for s in cls.WEIGHTS)
        current_score = max(0, min(100, 100 - active_deduction))

        # Remediation %
        total_tracked = resolved_count + active_count
        if total_tracked > 0:
            remediation_pct = round((resolved_count / total_tracked) * 100.0, 1)
        else:
            remediation_pct = 100.0

        if current_score >= 80:
            risk_rating = "Low Risk (Good)"
        elif current_score >= 55:
            risk_rating = "Moderate Risk (Needs Attention)"
        else:
            risk_rating = "Critical Risk (Action Required)"

        return {
            "initial_security_score": initial_score,
            "current_security_score": current_score,
            "risk_rating": risk_rating,
            "remediation_completion_pct": remediation_pct,
            "active_vulnerabilities_count": active_count,
            "resolved_vulnerabilities_count": resolved_count,
            "reopened_vulnerabilities_count": reopened_count,
            "false_positives_count": fp_count,
            "accepted_risks_count": accepted_risk_count,
            "severity_breakdown": {
                "critical": active_sev["CRITICAL"],
                "high": active_sev["HIGH"],
                "medium": active_sev["MEDIUM"],
                "low": active_sev["LOW"],
            },
            "initial_severity_breakdown": {
                "critical": initial_sev["CRITICAL"],
                "high": initial_sev["HIGH"],
                "medium": initial_sev["MEDIUM"],
                "low": initial_sev["LOW"],
            },
            "status_breakdown": status_counts,
            "scoring_formula": "Score = 100 - (Critical*25 + High*12 + Medium*5 + Low*2)",
        }


SCORING_ENGINE = SecurityScoringEngine()
