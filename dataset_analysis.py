import pandas as pd

data = pd.read_csv(
    "datasets/KDDTrain+.txt",
    header=None
)

print("CYBERSHIELD DATASET ANALYSIS")
print("-" * 40)

print("Dataset Shape:", data.shape)

print("\nFirst Five Records:")
print(data.head())

print("\nMissing Values:")
print(data.isnull().sum().sum())

print("\nAttack Distribution:")
print(data[41].value_counts())

print("\nDuplicate Records:")
print(data.duplicated().sum())