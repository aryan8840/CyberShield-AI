import pandas as pd
import time

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.metrics import classification_report
from sklearn.metrics import confusion_matrix

data = pd.read_csv("datasets/phishing_processed.csv")

X = data.drop("label", axis=1)
y = data["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("CYBERSHIELD PHISHING DETECTOR")
print("-" * 40)

print("Training Records:", len(X_train))
print("Testing Records:", len(X_test))

print("\nTraining Model...", flush=True)

start = time.time()

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced",
    n_jobs=2
)

model.fit(X_train, y_train)

predictions = model.predict(X_test)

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
    target_names=["LEGITIMATE", "PHISHING"],
    zero_division=0
))

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

print("Correct Legitimate URLs:", tn)
print("False Alarms:", fp)
print("Missed Phishing URLs:", fn)
print("Detected Phishing URLs:", tp)
import joblib
import os

os.makedirs("models", exist_ok=True)

bundle = {
    "model": model,
    "features": X.columns.tolist()
}

joblib.dump(bundle, "models/phishing_model.pkl")

print("\nPHISHING MODEL SAVED SUCCESSFULLY")