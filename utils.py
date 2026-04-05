def detect_anomaly(row):
    
    # Rule 1: High Traffic
    if row["bandwidth_usage"] > 85:
        return "High Traffic Spike"

    # Rule 2: Possible Intrusion
    if row["request_rate"] > 120 and row["error_rate"] > 5:
        return "Possible DDoS / Intrusion"

    # Rule 3: Network Failure
    if row["latency"] > 100 and row["error_rate"] > 20:
        return "Network Failure"

    # Rule 4: Suspicious Behavior
    if row["protocol"] == "ICMP" and row["request_rate"] > 100:
        return "ICMP Flood Attack"

    return "Normal"