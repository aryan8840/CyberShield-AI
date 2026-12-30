import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score

data = pd.read_csv("ml_dataset.csv")

X = data.drop("label", axis=1)
y = data["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

model = DecisionTreeClassifier(random_state=42)

model.fit(X_train, y_train)
import joblib

joblib.dump(model, "cybershield_model.pkl")

print("ML Model Saved Successfully")

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("CYBERSHIELD ML DETECTOR")
print("-" * 40)

print("Training Samples:", len(X_train))
print("Testing Samples:", len(X_test))

print("Actual Labels:", y_test.tolist())
print("Predicted Labels:", predictions.tolist())

print("Model Accuracy:", accuracy * 100, "%")
print("Model Trained Successfully")
print("\nCYBERSHIELD THREAT PREDICTION")
print("-" * 40)

failed = int(input("Enter failed login attempts: "))
packets = int(input("Enter packets per second: "))
ports = int(input("Enter unique ports: "))

new_data = pd.DataFrame({
    "failed_logins": [failed],
    "packets_per_second": [packets],
    "unique_ports": [ports]
})

result = model.predict(new_data)

print("\nPrediction:", result[0])

if result[0] == "ATTACK":
    print("WARNING: Potential Cyber Threat Detected")
else:
    print("Network Activity is Normal")