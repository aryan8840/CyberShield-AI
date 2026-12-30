import pandas as pd
import time
import joblib

from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report
from sklearn.metrics import confusion_matrix
from sklearn.metrics import accuracy_score

train = pd.read_csv(
    "datasets/KDDTrain+.txt",
    header=None
)

test = pd.read_csv(
    "datasets/KDDTest+.txt",
    header=None
)

bundle = joblib.load("models/intrusion_model.pkl")

features = bundle["features"]
preprocessor = bundle["preprocessor"]

# Select normal training records
normal_train = train[train[41] == "normal"]

X_train = normal_train.iloc[:, :41].copy()
X_test = test.iloc[:, :41].copy()

X_train.columns = features
X_test.columns = features

y_test = (test[41] != "normal").astype(int)

# Encode network features
X_train_encoded = preprocessor.transform(X_train)
X_test_encoded = preprocessor.transform(X_test)

print("CYBERSHIELD ANOMALY DETECTION")
print("-" * 40)

print("Normal Training Records:", len(X_train))
print("Testing Records:", len(X_test))

print("\nTraining Isolation Forest...", flush=True)

start = time.time()

model = IsolationForest(
    n_estimators=100,
    contamination=0.05,
    random_state=42,
    n_jobs=2
)

model.fit(X_train_encoded)

predictions = model.predict(X_test_encoded)

# Convert -1 to attack and 1 to normal
predictions = (predictions == -1).astype(int)

accuracy = accuracy_score(y_test, predictions)

print("\nModel Trained Successfully")

print("Accuracy:", round(accuracy * 100, 2), "%")

print("Execution Time:",
      round(time.time() - start, 2), "seconds")

print("\nClassification Report:")

print(classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["NORMAL", "ATTACK"],
    zero_division=0
))

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

print("Correct Normal Predictions:", tn)
print("False Alarms:", fp)
print("Missed Attacks:", fn)
print("Detected Attacks:", tp)
import os

os.makedirs("models", exist_ok=True)

anomaly_bundle = {
    "model": model,
    "preprocessor": preprocessor,
    "features": features
}

joblib.dump(
    anomaly_bundle,
    "models/anomaly_model.pkl"
)

print("\nANOMALY MODEL SAVED SUCCESSFULLY")