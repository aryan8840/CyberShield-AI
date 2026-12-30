
import pandas as pd
from urllib.parse import urlsplit

df = pd.read_csv(
    "datasets/phishing_urls.csv",
    usecols=["URL", "label"]
)

df = df.dropna().drop_duplicates(subset=["URL"])


def get_hostname(url):

    try:
        if "://" not in url:
            url = "https://" + url

        return urlsplit(url).hostname or ""

    except ValueError:
        return ""


df["hostname"] = df["URL"].apply(get_hostname)

df = df[df["hostname"] != ""].copy()

df["has_www"] = df["hostname"].str.startswith("www.")

df["category"] = df["label"].map({
    0: "PHISHING",
    1: "LEGITIMATE"
})

print("\nCyberShield Dataset Bias Analysis")
print("-" * 50)

print("\nTotal URLs:", len(df))

print("\nLabel Distribution:")
print(df["category"].value_counts())

print("\nWWW Distribution:")

print(pd.crosstab(
    df["has_www"],
    df["category"]
))

print("\nPercentage Distribution:")

print(pd.crosstab(
    df["has_www"],
    df["category"],
    normalize="index"
).mul(100).round(2))
