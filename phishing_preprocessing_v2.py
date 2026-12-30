
import pandas as pd
from urllib.parse import urlsplit
from url_features_v2 import extract_features

print("Loading dataset...")

df = pd.read_csv(
    "datasets/phishing_urls.csv",
    usecols=["URL", "label"]
)

df = df.dropna().drop_duplicates(subset=["URL"])

records = []
skipped = 0

print("Extracting V2 features...")

for url, label in zip(df["URL"], df["label"]):

    try:

        features = extract_features(url)

        normalized_url = url

        if "://" not in normalized_url:
            normalized_url = "http://" + normalized_url

        hostname = urlsplit(normalized_url).hostname

        if not hostname:
            raise ValueError("Invalid hostname")

        hostname = hostname.lower().rstrip(".")

        if hostname.startswith("www."):
            hostname = hostname[4:]

        features["domain"] = hostname
        features["label"] = 1 - int(label)

        records.append(features)

    except (ValueError, TypeError):
        skipped += 1

    if (len(records) + skipped) % 25000 == 0:
        print("Processed:", len(records) + skipped)

processed = pd.DataFrame(records)

processed.to_csv(
    "datasets/phishing_processed_v2.csv",
    index=False
)

print("\nPreprocessing Completed")
print("-" * 45)

print("Total Records:", len(processed))
print("Skipped Records:", skipped)
print("Total Features:", len(processed.columns) - 2)
print("Unique Domains:", processed["domain"].nunique())

print("\nLabel Distribution:")
print(processed["label"].value_counts())

print("\nMissing Values:")
print(processed.isnull().sum().sum())

print("\nDataset Saved Successfully!")
