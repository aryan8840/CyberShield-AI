
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

print("Loading AI Models...")

rf_bundle = joblib.load(
    "models/intrusion_model.pkl"
)

iso_bundle = joblib.load(
    "models/anomaly_model.pkl"
)

rf = rf_bundle["model"]
iso = iso_bundle["model"]

features = rf_bundle["features"]
threshold = rf_bundle["threshold"]

print("Loading Test Dataset...")

df = pd.read_csv(
    "datasets/KDDTest+.txt",
    header=None
)

df.columns = features + ["label", "difficulty"]

X = df[features]

y = (df["label"] != "normal").astype(int)

X_rf = rf_bundle["preprocessor"].transform(X)

X_iso = iso_bundle["preprocessor"].transform(
    X[iso_bundle["features"]]
)

print("Generating Predictions...")

rf_probability = rf.predict_proba(X_rf)[:, 1]

rf_prediction = (
    rf_probability >= threshold
).astype(int)

iso_prediction = (
    iso.predict(X_iso) == -1
).astype(int)

hybrid_or = (
    (rf_prediction == 1) |
    (iso_prediction == 1)
).astype(int)

hybrid_and = (
    (rf_prediction == 1) &
    (iso_prediction == 1)
).astype(int)


def evaluate(name, predictions):

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    print("\n" + "=" * 45)
    print(name)
    print("=" * 45)

    print("Accuracy:",
          round(accuracy_score(y, predictions)*100, 2))

    print("Precision:",
          round(precision_score(y, predictions)*100, 2))

    print("Recall:",
          round(recall_score(y, predictions)*100, 2))

    print("F1 Score:",
          round(f1_score(y, predictions)*100, 2))

    print("False Positives:", fp)
    print("False Negatives:", fn)

    print("False Positive Rate:",
          round(fp / (fp + tn) * 100, 2))


evaluate("Random Forest", rf_prediction)

evaluate("Isolation Forest", iso_prediction)

evaluate("Hybrid OR Logic", hybrid_or)

evaluate("Hybrid AND Logic", hybrid_and)

print("\nEvaluation Completed!")

print("\nAI Model Agreement Analysis")
print("=" * 50)

cases = {
    "Both Models Detect Attack":
        (rf_prediction == 1) & (iso_prediction == 1),

    "Only Random Forest Detects Attack":
        (rf_prediction == 1) & (iso_prediction == 0),

    "Only Isolation Forest Detects Attack":
        (rf_prediction == 0) & (iso_prediction == 1),

    "Both Models Predict Normal":
        (rf_prediction == 0) & (iso_prediction == 0)
}

for name, mask in cases.items():

    total = int(mask.sum())

    actual_attacks = int(y[mask].sum())

    normal_records = total - actual_attacks

    attack_rate = (
        actual_attacks / total * 100
        if total > 0 else 0
    )

    print("\n" + name)
    print("-" * 45)

    print("Total Records:", total)
    print("Actual Attacks:", actual_attacks)
    print("Normal Records:", normal_records)
    print("Actual Attack Rate:", round(attack_rate, 2), "%")
