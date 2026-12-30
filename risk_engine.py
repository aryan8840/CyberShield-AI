
def assess_risk(rf_attack, anomaly_detected):

    if rf_attack and anomaly_detected:

        return {
            "risk_level": "HIGH",
            "agreement": "BOTH_MODELS",
            "priority": 1,
            "recommended_action": "Priority Investigation",
            "assessment": "Both AI models detected a threat."
        }

    elif rf_attack:

        return {
            "risk_level": "MEDIUM",
            "agreement": "RANDOM_FOREST_ONLY",
            "priority": 2,
            "recommended_action": "Manual Investigation",
            "assessment": "Known attack pattern detected."
        }

    elif anomaly_detected:

        return {
            "risk_level": "MEDIUM",
            "agreement": "ISOLATION_FOREST_ONLY",
            "priority": 2,
            "recommended_action": "Anomaly Investigation",
            "assessment": "Unusual network behavior detected."
        }

    else:

        return {
            "risk_level": "LOW",
            "agreement": "NEITHER_MODEL",
            "priority": 3,
            "recommended_action": "Continue Monitoring",
            "assessment": "No threat detected. Safety is not guaranteed."
        }


if __name__ == "__main__":

    cases = [
        (True, True),
        (True, False),
        (False, True),
        (False, False)
    ]

    print("CyberShield Intelligent Risk Engine")
    print("=" * 50)

    for rf, anomaly in cases:

        print("\nRandom Forest:", rf)
        print("Isolation Forest:", anomaly)

        result = assess_risk(rf, anomaly)

        for key, value in result.items():
            print(f"{key}: {value}")
