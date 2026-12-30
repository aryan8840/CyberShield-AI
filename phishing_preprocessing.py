import pandas as pd
from url_features import extract_features

data = pd.read_csv("datasets/phishing_urls.csv")

print("Original Dataset:", data.shape)

# Required columns
data = data[["URL", "label"]].copy()

# Remove missing values
data = data.dropna()

# Remove duplicate URLs
data = data.drop_duplicates(subset=["URL"])

# Convert labels: 1 = Attack, 0 = Normal
data["label"] = 1 - data["label"].astype(int)

print("Cleaned Dataset:", data.shape)

print("\nExtracting URL Features...")

feature_data = []

for url in data["URL"]:

    try:
        features = extract_features(str(url))
    except ValueError:
        features = None

    feature_data.append(features)

valid = [f is not None for f in feature_data]

processed_data = pd.DataFrame(
    [f for f in feature_data if f is not None]
)

processed_data["label"] = (
    data.loc[valid, "label"].to_numpy()
)

processed_data.to_csv(
    "datasets/phishing_processed.csv",
    index=False
)

print("\nFEATURE EXTRACTION COMPLETED")

print("Processed Shape:", processed_data.shape)

print("\nFirst 5 Records:")
print(processed_data.head())

print("\nLabel Distribution:")
print(processed_data["label"].value_counts())

print("\nDataset Saved Successfully")