import pandas as pd
from sklearn.ensemble import IsolationForest

data = pd.read_csv("ml_dataset.csv")

X = data.drop("label", axis=1)

print("CYBERSHIELD ANOMALY DETECTOR")
print("-" * 40)

model = IsolationForest(
    n_estimators=100,
    contamination=0.1,
    random_state=42
)

model.fit(X)

predictions = model.predict(X)

data["anomaly_score"] = model.decision_function(X)

data["prediction"] = [
    "ANOMALY" if p == -1 else "NORMAL"
    for p in predictions
]

print("\nDetection Results:")
print(data.to_string(index=False))

print("\nDetection Summary:")
print(data["prediction"].value_counts())

data.to_csv("anomaly_report.csv", index=False)

print("\nReport Saved Successfully")
