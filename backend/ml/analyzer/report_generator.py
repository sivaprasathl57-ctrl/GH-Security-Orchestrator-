import json
from datetime import datetime


# --------------------------------------------------
# 1. Calculate risk score
# --------------------------------------------------

def calculate_risk_score(rule_findings):
    """
    Calculate a simple prototype risk score.

    High severity   = 50 points
    Medium severity = 25 points
    Low severity    = 10 points
    """

    risk_score = 0

    severity_counts = {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for finding in rule_findings:

        severity = finding.get("severity", "Low")

        if severity == "High":
            risk_score += 50
            severity_counts["High"] += 1

        elif severity == "Medium":
            risk_score += 25
            severity_counts["Medium"] += 1

        elif severity == "Low":
            risk_score += 10
            severity_counts["Low"] += 1

    # Maximum score is limited to 100
    if risk_score > 100:
        risk_score = 100

    if risk_score >= 75:
        risk_level = "High"

    elif risk_score >= 40:
        risk_level = "Medium"

    elif risk_score > 0:
        risk_level = "Low"

    else:
        risk_level = "Informational"

    return risk_score, risk_level, severity_counts


# --------------------------------------------------
# 2. Save JSON report
# --------------------------------------------------

def save_json_report(
    file_path,
    prediction,
    confidence,
    rule_findings,
    output_path="security_report.json"
):
    """
    Save complete security analysis as JSON.
    """

    risk_score, risk_level, severity_counts = (
        calculate_risk_score(rule_findings)
    )

    report = {
        "scan_time": datetime.now().isoformat(),

        "scanned_file": file_path,

        "ml_prediction": prediction,

        "ml_confidence": round(confidence, 2),

        "risk_score": risk_score,

        "risk_level": risk_level,

        "severity_counts": severity_counts,

        "rule_findings_count": len(rule_findings),

        "rule_findings": rule_findings,

        "final_result": (
            "Security patterns detected"
            if rule_findings
            else "No rule-based security patterns detected"
        ),

        "manual_review_required": True
    }

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )

    print()
    print("JSON report saved successfully.")
    print("Report path:", output_path)
    print("Risk score:", risk_score, "/ 100")
    print("Risk level:", risk_level)