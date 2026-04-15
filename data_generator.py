import random
import pandas as pd
from datetime import datetime, timedelta
import numpy as np

departments = ["HR", "Admin", "Guest"]
protocols = ["TCP", "UDP", "ICMP"]

def generate_ip():
    return f"192.168.{random.randint(1,5)}.{random.randint(1,254)}"

def generate_dataset(n=5000):

    data = []
    current_time = datetime.now()

    for i in range(n):

        dept = random.choice(departments)

        # ---------------- BASE NORMAL DISTRIBUTION ----------------
        traffic = np.random.normal(50, 15)
        latency = np.random.normal(15, 5)
        error_rate = np.random.normal(2, 2)
        request_rate = np.random.normal(40, 20)

        event_prob = random.random()

        # ---------------- CONTROLLED EVENT DISTRIBUTION ----------------
        if event_prob < 0.65:
            event = "normal"

        elif event_prob < 0.80:
            event = "high"
            traffic = np.random.normal(80, 10)
            latency = np.random.normal(40, 10)

        elif event_prob < 0.92:
            event = "intrusion"
            traffic = np.random.normal(85, 10)
            request_rate = np.random.normal(130, 30)
            error_rate = np.random.normal(10, 5)

        else:
            event = "failure"
            latency = np.random.normal(120, 30)
            error_rate = np.random.normal(20, 10)
            traffic = np.random.normal(60, 20)

        # ---------------- RANDOM LABEL NOISE ----------------
        if random.random() < 0.05:
            event = random.choice(["normal", "high", "intrusion", "failure"])

        # ---------------- CLIPPING (VERY IMPORTANT) ----------------
        traffic = max(0, min(100, traffic))
        latency = max(1, latency)
        error_rate = max(0, error_rate)
        request_rate = max(1, request_rate)

        # ---------------- SEVERITY ----------------
        if event == "normal":
            severity = "low"
        elif event == "high":
            severity = "medium"
        else:
            severity = "high"

        # ---------------- ADDITIONAL REALISM ----------------
        packet_size = int(np.random.normal(800, 300))
        packet_size = max(64, min(1500, packet_size))

        noise_feature = random.uniform(0, 100)

        data.append({
            "timestamp": current_time + timedelta(seconds=i),
            "src_ip": generate_ip(),
            "dest_ip": generate_ip(),
            "department": dept,
            "protocol": random.choice(protocols),
            "packet_size": packet_size,
            "latency": round(latency, 2),
            "bandwidth_usage": round(traffic, 2),
            "request_rate": round(request_rate, 2),
            "error_rate": round(error_rate, 2),
            "noise_feature": noise_feature,
            "event_type": event,
            "severity": severity
        })

    df = pd.DataFrame(data)

    # ---------------- SHUFFLE DATASET ----------------
    df = df.sample(frac=1).reset_index(drop=True)

    return df