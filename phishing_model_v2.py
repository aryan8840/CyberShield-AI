
import pandas as pd
import joblib
import time
import tldextract

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

print("Loading V2 Dataset...")

df = pd.read_csv(
    "datasets/phishing_processed_v2.csv"
)

extractor = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True
)


def get_domain(hostname):

    result = extractor(hostname)

    return (
        result.top_domain_under_public_suffix
        or hostname
    )


print("Preparing Domain Groups...")

groups = df["domain"].apply(get_domain)

X = df.drop(columns=["label", "domain"])
y = df["label"]

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.2,
    random_state=42
)

train_index, test_index = next(
    splitter.split(X, y, groups)
)

X_train = X.iloc[train_index]
X_test = X.iloc[test_index]

y_train = y.iloc[train_index]
y_test = y.iloc[test_index]

overlap = set(
    groups.iloc[train_index]
) & set(
    groups.iloc[test_index]
)

print("\nTraining Records:", len(X_train))
print("Testing Records:", len(X_test))
print("Domain Overlap:", len(overlap))

print("\nTest Label Distribution:")
print(y_test.value_counts())

assert len(overlap) == 0
assert y_train.nunique() == 2
assert y_test.nunique() == 2

print("\nTraining Random Forest V2...")

start = time.time()

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=2
)

model.fit(X_train, y_train)

training_time = time.time() - start

predictions = model.predict(X_test)

print("\nCyberShield Phishing Model V2")
print("-" * 45)

print("Accuracy:",
      round(accuracy_score(y_test, predictions)*100, 2))

print("Precision:",
      round(precision_score(y_test, predictions)*100, 2))

print("Recall:",
      round(recall_score(y_test, predictions)*100, 2))

print("F1 Score:",
      round(f1_score(y_test, predictions)*100, 2))

matrix = confusion_matrix(
    y_test, predictions, labels=[0, 1]
)

tn, fp, fn, tp = matrix.ravel()

print("\nConfusion Matrix:")
print(matrix)

print("\nTrue Negatives:", tn)
print("False Positives:", fp)
print("False Negatives:", fn)
print("True Positives:", tp)

print("False Positive Rate:",
      round(fp / (fp + tn) * 100, 2))

print("\nTraining Time:",
      round(training_time, 2), "seconds")

joblib.dump(
    {
        "model": model,
        "features": X.columns.tolist(),
        "version": "2.0"
    },
    "models/phishing_model_v2.pkl"
)

pd.DataFrame({
    "row_index": test_index
}).to_csv(
    "datasets/phishing_test_indices_v2.csv",
    index=False
)

print("\nV2 Model Saved Successfully!")
