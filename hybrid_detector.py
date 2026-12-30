import pandas as pd
import joblib

from sklearn.metrics import accuracy_score
from sklearn.metrics import confusion_matrix
from sklearn.metrics import classification_report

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

test = pd.read_csv(
    "datasets/KDDTest+.txt",
    header=None
)

X_test = test.iloc[:, :41].copy()
X_test.columns = features

y_test = (test[41] != "normal").astype(int)

encoded = preprocessor.transform(X_test)

# Random Forest prediction
rf_probabilities = rf_model.predict_proba(
    encoded
)[:, 1]

rf_predictions = (
    rf_probabilities >= threshold
).astype(int)

# Isolation Forest prediction
iso_predictions = (
    iso_model.predict(encoded) == -1
).astype(int)

# Hybrid prediction
hybrid_predictions = (
    (rf_predictions == 1) |
    (iso_predictions == 1)
).astype(int)

accuracy = accuracy_score(
    y_test, hybrid_predictions
)

print("CYBERSHIELD HYBRID AI ENGINE")
print("-" * 40)

print("Hybrid Accuracy:",
      round(accuracy * 100, 2), "%")

tn, fp, fn, tp = confusion_matrix(
    y_test,
    hybrid_predictions,
    labels=[0, 1]
).ravel()

print("Correct Normal Predictions:", tn)
print("False Alarms:", fp)
print("Missed Attacks:", fn)
print("Detected Attacks:", tp)

print("\nClassification Report:")

print(classification_report(
    y_test,
    hybrid_predictions,
    labels=[0, 1],
    target_names=["NORMAL", "ATTACK"],
    zero_division=0
))