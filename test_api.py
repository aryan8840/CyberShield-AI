import pandas as pd
import json

data = pd.read_csv("datasets/KDDTest+.txt", header=None)

sample = data.iloc[0, :41].tolist()

request = {
    "network_data": sample
}

with open("test_request.json", "w") as file:
    json.dump(
        request,
        file,
        indent=4,
        default=lambda x: x.item()
    )

print("JSON file created successfully")
print("Total features:", len(sample))