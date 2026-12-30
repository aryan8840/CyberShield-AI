
from url_features import extract_features
from phishing_detector import detect_phishing
import joblib

bundle = joblib.load("models/phishing_model.pkl")

model = bundle["model"]
features = bundle["features"]

print("\nMODEL CLASSES:", model.classes_)

print("\nFEATURE IMPORTANCE")
print("-" * 45)

importance = sorted(
    zip(features, model.feature_importances_),
    key=lambda x: x[1],
    reverse=True
)

for name, score in importance:
    print(f"{name}: {score * 100:.2f}%")

urls = [
    "https://google.com",
    "https://www.google.com",
    "https://github.com",
    "https://www.github.com",
    "https://www.microsoft.com"
]

for url in urls:

    print("\n" + "-" * 45)
    print("URL:", url)

    data = extract_features(url)

    for name, value in data.items():
        print(f"{name}: {value}")

    result = detect_phishing(url)

    print("Prediction:", result["prediction"])
    print("Probability:", result["phishing_probability"])
