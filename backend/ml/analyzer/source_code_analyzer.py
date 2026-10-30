import os
import sys
import joblib
from report_generator import save_json_report

# --------------------------------------------------
# 1. Import security rules
# --------------------------------------------------

try:
    from backend.ml.analyzer.security_rules import analyze_security_rules
except ModuleNotFoundError:
    from security_rules import analyze_security_rules


# --------------------------------------------------
# 2. Find trained model
# --------------------------------------------------

current_file = os.path.abspath(__file__)

analyzer_folder = os.path.dirname(current_file)

ml_folder = os.path.dirname(analyzer_folder)

model_path = os.path.join(
    ml_folder,
    "models",
    "code_security_model.pkl"
)


# --------------------------------------------------
# 3. Load trained model
# --------------------------------------------------

if not os.path.exists(model_path):
    print("Error: Trained model was not found.")
    print("Expected model path:", model_path)
    sys.exit()

try:
    model = joblib.load(model_path)

except Exception as error:
    print("Error loading model:", error)
    sys.exit()


# --------------------------------------------------
# 4. Read source-code file
# --------------------------------------------------

file_path = input(
    "Enter source-code file path: "
).strip()

if not os.path.exists(file_path):
    print("Error: Source-code file does not exist.")
    sys.exit()

if not os.path.isfile(file_path):
    print("Error: Selected path is not a file.")
    sys.exit()

try:
    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="ignore"
    ) as file:
        source_code = file.read()

except Exception as error:
    print("Error reading source file:", error)
    sys.exit()

if not source_code.strip():
    print("Error: Source-code file is empty.")
    sys.exit()


# --------------------------------------------------
# 5. ML prediction
# --------------------------------------------------

try:
    prediction = model.predict([source_code])[0]

    probabilities = model.predict_proba([source_code])[0]

    confidence = max(probabilities) * 100

except Exception as error:
    print("Error during ML prediction:", error)
    sys.exit()


# --------------------------------------------------
# 6. Rule-based analysis
# --------------------------------------------------

try:
    rule_findings = analyze_security_rules(source_code)

except Exception as error:
    print("Error during security-rule analysis:", error)
    rule_findings = []


# --------------------------------------------------
# 7. Display ML result
# --------------------------------------------------

print()
print("=" * 60)
print("AI SOURCE-CODE ANALYSIS RESULT")
print("=" * 60)

print("File:", file_path)
print("Predicted category:", prediction)
print("Confidence: {:.2f}%".format(confidence))


# --------------------------------------------------
# 8. Display security-rule findings
# --------------------------------------------------

print()
print("-" * 60)
print("SECURITY RULE FINDINGS")
print("-" * 60)

if rule_findings:

    print("Potential security patterns detected:")
    print()

    for index, finding in enumerate(rule_findings, start=1):

        print(f"{index}. Type:", finding.get("type", "Unknown"))
        print("   Rule:", finding.get("rule", "Unknown"))
        print("   Severity:", finding.get("severity", "Unknown"))
        print("   Line:", finding.get("line", "Unknown"))
        print("   Code:", finding.get("code", "Unavailable"))
        print(
            "   Description:",
            finding.get("message", "No description")
        )
        print(
            "   Correction:",
            finding.get("correction", "No correction")
        )
        print()

else:

    print("No rule-based security patterns detected.")


# --------------------------------------------------
# 9. Security suggestions
# --------------------------------------------------

print()
print("-" * 60)
print("SUGGESTED SECURITY CHECKS")
print("-" * 60)

if prediction == "security_issue":

    print("Potential security issue detected.")
    print()
    print("1. Check whether user input is validated.")
    print("2. Check whether secrets are hardcoded.")
    print("3. Check whether SQL queries use parameters.")
    print("4. Check authentication and authorization.")
    print("5. Check command execution functions.")
    print("6. Check file upload and path traversal risks.")
    print("7. Review the finding manually.")

elif prediction == "syntax_error":

    print("Possible syntax error.")
    print("Check brackets, indentation, quotes, and colons.")

elif prediction == "runtime_error":

    print("Possible runtime error.")
    print("Check variable names, data types, and null values.")

elif prediction == "logic_error":

    print("Possible logic error.")
    print("Check conditions, loops, calculations, and return values.")

elif prediction == "no_error":

    print("No obvious issue detected by the ML model.")
    print("Manual security testing is still required.")

else:

    print("Unknown category returned by the model.")


# --------------------------------------------------
# 10. Final combined result
# --------------------------------------------------

print()
print("-" * 60)
print("FINAL ANALYSIS SUMMARY")
print("-" * 60)

if rule_findings:

    print("Security patterns detected.")
    print("Manual review is required.")

elif prediction == "security_issue":

    print("ML model detected a possible security issue.")

else:

    print("No confirmed security issue detected.")


# --------------------------------------------------
# 11. Confidence warning
# --------------------------------------------------

if confidence < 60:

    print()
    print("LOW CONFIDENCE RESULT")
    print("Developer clarification or manual review is required.")
    print("The ML model is still a basic prototype.")

# --------------------------------------------------
# 12. Save JSON report
# --------------------------------------------------

save_json_report(
    file_path=file_path,
    prediction=prediction,
    confidence=confidence,
    rule_findings=rule_findings,
    output_path="security_report.json"
)
# --------------------------------------------------
# 12. Completion
# --------------------------------------------------

print()
print("=" * 60)
print("Analysis completed.")
print("=" * 60)