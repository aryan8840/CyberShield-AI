
import joblib
import pandas as pd

from phishing_detector import detect_phishing
from url_features_v2 import extract_features

bundle = joblib.load("models/phishing_model_v2.pkl")

model = bundle["model"]
features = bundle["features"]

urls = [
    "https://google.com",
    "https://www.amazon.in",
    "https://github.com",
    "https://www.microsoft.com",
    "https://www.wikipedia.org",
    "https://www.apple.com",
    "https://www.linkedin.com",
    "https://www.paypal.com",
    "https://www.youtube.com",
    "https://www.infosys.com"
]

v1_correct = 0
v2_correct = 0

print("\nCyberShield V1 vs V2")
print("=" * 50)

for url in urls:

    old = detect_phishing(url)

    data = extract_features(url)

    X = pd.DataFrame(
        [data],
        columns=features
    )

    prediction = model.predict(X)[0]

    phishing_index = list(model.classes_).index(1)

    probability = model.predict_proba(X)[0][phishing_index]

    new_prediction = (
        "PHISHING" if prediction == 1
        else "LEGITIMATE"
    )

    print("\nURL:", url)

    print("V1:", old["prediction"],
          old["phishing_probability"], "%")

    print("V2:", new_prediction,
          round(probability * 100, 2), "%")

    if old["prediction"] == "LEGITIMATE":
        v1_correct += 1

    if new_prediction == "LEGITIMATE":
        v2_correct += 1

print("\n" + "=" * 50)

print("V1 Correct:", v1_correct, "/ 10")
print("V2 Correct:", v2_correct, "/ 10")

print("V1 False Positive Rate:",
      (10 - v1_correct) * 10, "%")

print("V2 False Positive Rate:",
      (10 - v2_correct) * 10, "%")
