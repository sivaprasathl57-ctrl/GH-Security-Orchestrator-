import os
import joblib


current_file = os.path.abspath(__file__)

analyzer_folder = os.path.dirname(current_file)

ml_folder = os.path.dirname(analyzer_folder)

model_path = os.path.join(
    ml_folder,
    "models",
    "code_security_model.pkl"
)


model = joblib.load(model_path)

print("AI Security Analyzer")
print("--------------------")

text = input("Enter code issue or VAPT finding: ")

prediction = model.predict([text])[0]

probabilities = model.predict_proba([text])[0]

confidence = max(probabilities) * 100

print()
print("Predicted category:", prediction)
print("Confidence: {:.2f}%".format(confidence))

if prediction == "security_issue":
    print()
    print("Potential security vulnerability detected.")

if confidence < 60:
    print()
    print("AI is uncertain.")
    print("Developer clarification or manual review is required.")
else:
    print()
    print("Prediction confidence is acceptable.")