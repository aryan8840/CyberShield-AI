import joblib
import pandas as pd

bundle = joblib.load("models/intrusion_model.pkl")

model = bundle["model"]
preprocessor = bundle["preprocessor"]
threshold = bundle["threshold"]
features = bundle["features"]


def detect_intrusion(network_data):

    data = pd.DataFrame(
        [network_data],
        columns=features
    )

    encoded_data = preprocessor.transform(data)

    probability = model.predict_proba(
        encoded_data
    )[0][1]

    if probability >= threshold:
        result = "ATTACK"
    else:
        result = "NORMAL"

    return {
        "prediction": result,
        "attack_probability": round(
            float(probability) * 100, 2
        )
    }


if __name__ == "__main__":

    test_data = pd.read_csv(
        "datasets/KDDTest+.txt",
        header=None
    )

    print("CYBERSHIELD INTRUSION DETECTOR")
    print("-" * 40)

    for i in range(10):

        sample = test_data.iloc[i, :41].tolist()

        actual = test_data.iloc[i, 41]

        result = detect_intrusion(sample)

        print("\nSample:", i + 1)
        print("Actual:", actual)
        print("Prediction:", result["prediction"])
        print("Attack Probability:",
              result["attack_probability"], "%")