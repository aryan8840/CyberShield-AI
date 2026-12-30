import pandas as pd

train = pd.read_csv("datasets/KDDTrain+.txt", header=None)
test = pd.read_csv("datasets/KDDTest+.txt", header=None)

columns = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty"
]

train.columns = columns
test.columns = columns

print("Training Dataset:", train.shape)
print("Testing Dataset:", test.shape)

print("\nNetwork Protocols:")
print(train["protocol_type"].value_counts())

print("\nAttack Types:")
print(train["label"].value_counts())

print("\nColumn Naming Completed")
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder

X_train = train.drop(["label", "difficulty"], axis=1)
X_test = test.drop(["label", "difficulty"], axis=1)

y_train = (train["label"] != "normal").astype(int)
y_test = (test["label"] != "normal").astype(int)

categorical_columns = [
    "protocol_type",
    "service",
    "flag"
]

preprocessor = ColumnTransformer(
    transformers=[
        ("encoder",
         OneHotEncoder(handle_unknown="ignore"),
         categorical_columns)
    ],
    remainder="passthrough"
)

X_train_encoded = preprocessor.fit_transform(X_train)
X_test_encoded = preprocessor.transform(X_test)

print("\nDATA PREPROCESSING COMPLETED")
print("-" * 40)

print("Original Training Shape:", X_train.shape)
print("Encoded Training Shape:", X_train_encoded.shape)
print("Encoded Testing Shape:", X_test_encoded.shape)

print("\nTraining Label Distribution:")
print(y_train.value_counts())
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import time

print("\nTRAINING RANDOM FOREST MODEL")
print("-" * 40)

start_time = time.time()

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=2
)

model.fit(X_train_encoded, y_train)

predictions = model.predict(X_test_encoded)

accuracy = accuracy_score(y_test, predictions)

end_time = time.time()

print("Model Trained Successfully")
print("Accuracy:", round(accuracy * 100, 2), "%")
print("Training and Testing Time:",
      round(end_time - start_time, 2), "seconds")
from sklearn.metrics import confusion_matrix
from sklearn.metrics import classification_report

cm = confusion_matrix(y_test, predictions, labels=[0, 1])

tn, fp, fn, tp = cm.ravel()

print("\nCYBERSHIELD MODEL EVALUATION")
print("-" * 40)

print("Confusion Matrix:")
print(cm)

print("\nCorrect Normal Predictions:", tn)
print("False Alarms:", fp)
print("Missed Attacks:", fn)
print("Detected Attacks:", tp)

print("\nClassification Report:")

print(classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["NORMAL", "ATTACK"],
    zero_division=0
))
from sklearn.model_selection import train_test_split
from sklearn.base import clone
from sklearn.metrics import precision_score
from sklearn.metrics import recall_score
from sklearn.metrics import f1_score

X_sub, X_val, y_sub, y_val = train_test_split(
    X_train,
    y_train,
    test_size=0.2,
    random_state=42,
    stratify=y_train
)

validation_preprocessor = clone(preprocessor)

X_sub_encoded = validation_preprocessor.fit_transform(X_sub)
X_val_encoded = validation_preprocessor.transform(X_val)

optimized_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced",
    n_jobs=2
)

optimized_model.fit(X_sub_encoded, y_sub)

probabilities = optimized_model.predict_proba(
    X_val_encoded
)[:, 1]

print("\nTHRESHOLD OPTIMIZATION")
print("-" * 50)

for threshold in [0.2, 0.3, 0.4, 0.5, 0.6]:

    pred = (probabilities >= threshold).astype(int)

    precision = precision_score(y_val, pred)
    recall = recall_score(y_val, pred)
    f1 = f1_score(y_val, pred)

    print(
        "Threshold:", threshold,
        "| Precision:", round(precision, 4),
        "| Recall:", round(recall, 4),
        "| F1:", round(f1, 4)
    )
    print("\nFINAL OPTIMIZED MODEL")
print("-" * 50)

threshold = 0.3

final_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced",
    n_jobs=2
)

final_model.fit(X_train_encoded, y_train)

test_probabilities = final_model.predict_proba(
    X_test_encoded
)[:, 1]

final_predictions = (
    test_probabilities >= threshold
).astype(int)

final_accuracy = accuracy_score(
    y_test, final_predictions
)

final_cm = confusion_matrix(
    y_test, final_predictions,
    labels=[0, 1]
)

new_tn, new_fp, new_fn, new_tp = final_cm.ravel()

print("Optimized Accuracy:",
      round(final_accuracy * 100, 2), "%")

print("Correct Normal Predictions:", new_tn)
print("False Alarms:", new_fp)
print("Missed Attacks:", new_fn)
print("Detected Attacks:", new_tp)

print("\nClassification Report:")

print(classification_report(
    y_test,
    final_predictions,
    labels=[0, 1],
    target_names=["NORMAL", "ATTACK"],
    zero_division=0
))
print("\nMODEL COMPARISON")
print("-" * 50)

print("Old Accuracy:", round(accuracy * 100, 2), "%")
print("New Accuracy:", round(final_accuracy * 100, 2), "%")

print("Old Missed Attacks:", fn)
print("New Missed Attacks:", new_fn)

print("Reduction in Missed Attacks:", fn - new_fn)

print("Old False Alarms:", fp)
print("New False Alarms:", new_fp)
import joblib
import os

os.makedirs("models", exist_ok=True)

model_bundle = {
    "model": final_model,
    "preprocessor": preprocessor,
    "threshold": threshold,
    "features": X_train.columns.tolist()
}

joblib.dump(
    model_bundle,
    "models/intrusion_model.pkl"
)

print("\nMODEL SAVED SUCCESSFULLY")
print("Location: models/intrusion_model.pkl")