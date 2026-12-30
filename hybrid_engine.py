from risk_engine import assess_risk
import joblib
import pandas as pd

rf_bundle = joblib.load(
    "models/intrusion_model.pkl"
)

iso_bundle = joblib.load(
    "models/anomaly_model.pkl"
)

rf_model = rf_bundle["model"]
iso_model = iso_bundle["model"]

preprocessor = rf_bundle["preprocessor"]
features = rf_bundle["features"]
threshold = rf_bundle["threshold"]


def detect_threat(network_data):

    data = pd.DataFrame(
        [network_data],
        columns=features
    )

    encoded = preprocessor.transform(data)

    attack_probability = float(
        rf_model.predict_proba(encoded)[0][1]
    )

    rf_attack = attack_probability >= threshold

    anomaly = bool(
        iso_model.predict(encoded)[0] == -1
    )

    anomaly_score = float(
        iso_model.decision_function(encoded)[0]
    )

    if rf_attack and anomaly:
        risk = "HIGH"

    elif rf_attack or anomaly:
        risk = "MEDIUM"

    else:
        risk = "LOW"

    return {
        "prediction": "ATTACK" if rf_attack or anomaly else "NORMAL",
        "attack_probability": round(
            attack_probability * 100, 2
        ),
        "anomaly_detected": anomaly,
        "anomaly_score": round(anomaly_score, 4),
        **assess_risk(bool(rf_attack), bool(anomaly))
    }


if __name__ == "__main__":

    test = pd.read_csv(
        "datasets/KDDTest+.txt",
        header=None
    )

    print("CYBERSHIELD HYBRID ENGINE")
    print("-" * 40)

    for i in range(50):

        sample = test.iloc[i, :41].tolist()

        result = detect_threat(sample)

        print("\nSample:", i + 1)
        print("Actual:", test.iloc[i, 41])

        for key, value in result.items():
            print(key, ":", value)
        