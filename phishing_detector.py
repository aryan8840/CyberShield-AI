import joblib
import pandas as pd

from url_features_v2 import extract_features

bundle = joblib.load("models/phishing_model_v2.pkl")

model = bundle["model"]
features = bundle["features"]


def detect_phishing(url):

    data = extract_features(url)

    X = pd.DataFrame([data], columns=features)

    prediction = model.predict(X)[0]

    phishing_index = list(model.classes_).index(1)

    probability = model.predict_proba(X)[0][phishing_index]

    return {
        "url": url,
        "prediction": "PHISHING" if prediction == 1 else "LEGITIMATE",
        "phishing_probability": round(probability * 100, 2),
        "model_version": "2.0"
    }


if __name__ == "__main__":

    while True:

        url = input("Enter URL: ").strip()

        if not url:
            break

        try:
            print(detect_phishing(url))

        except ValueError as error:
            print("Error:", error)
