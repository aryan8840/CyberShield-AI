
from phishing_detector import detect_phishing

urls = [
    "https://google.com",
    "https://www.amazon.in",
    "https://github.com",
    "https://www.microsoft.com",
    "https://www.wikipedia.org",
    "https://www.apple.com",
    "https://www.linkedin.com",
    "https://www.paypal.com",
    "https://www.youtube.com",
    "https://www.infosys.com"
]

correct = 0

print("\nCyberShield Phishing Model Evaluation")
print("-" * 60)

for url in urls:

    result = detect_phishing(url)

    prediction = result["prediction"]
    probability = result["phishing_probability"]

    print(f"\nURL: {url}")
    print(f"Prediction: {prediction}")
    print(f"Phishing Probability: {probability}%")

    if prediction == "LEGITIMATE":
        correct += 1
        print("Result: PASS")
    else:
        print("Result: FALSE POSITIVE")

print("\n" + "-" * 60)

print(f"Correct Predictions: {correct}/{len(urls)}")

print(f"False Positives: {len(urls) - correct}")

print(f"False Positive Rate: "
      f"{(len(urls) - correct) / len(urls) * 100:.2f}%")
