
import pandas as pd
import numpy as np

from datetime import timedelta


# ============================================
# CONFIGURATION
# ============================================

FAILED_LOGIN_WINDOW = 10
ACTIVITY_WINDOW = 10
IP_FAILED_LOGIN_THRESHOLD = 5
IP_ACCOUNT_THRESHOLD = 3

MAX_RISK_SCORE = 100

HIGH_RISK_THRESHOLD = 60
MEDIUM_RISK_THRESHOLD = 30


# ============================================
# TRAIN STATISTICAL BASELINE
# ============================================

def train_anomaly_model():

    rng = np.random.default_rng(42)

    # Simulated normal user activity
    normal_data = np.column_stack([

        rng.poisson(0.15, 1000),

        rng.binomial(1, 0.01, 1000),

        rng.integers(7, 23, 1000),

        rng.poisson(3, 1000)

    ])

    mean = np.mean(normal_data, axis=0)

    std = np.std(normal_data, axis=0)

    std = np.maximum(std, 0.1)

    return mean, std


# ============================================
# ANOMALY DETECTION ENGINE
# ============================================

def detect_anomaly(features, model):

    mean, std = model

    z_scores = np.abs(
        (features - mean) / std
    )

    anomaly_score = float(
        np.max(z_scores)
    )

    is_anomaly = anomaly_score > 2.5

    return (
        bool(is_anomaly),
        round(anomaly_score, 2)
    )


# ============================================
# MAIN LOG ANALYSIS ENGINE
# ============================================

def analyze_logs(logs):

    columns = [

        "ID",
        "Username",
        "Event",
        "Status",
        "IP Address",
        "Timestamp"

    ]

    output_columns = columns + [

        "Risk Score",
        "Risk Level",
        "AI Anomaly",
        "AI Anomaly Score",
        "IP Failed Attempts",
        "IP Targeted Accounts",
        "IP Threat",
        "Reason"

    ]

    if logs is None or len(logs) == 0:

        return pd.DataFrame(
            columns=output_columns
        )

    # Convert database records into DataFrame
    df = pd.DataFrame(
        logs,
        columns=columns
    )

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"],
        errors="coerce"
    )

    df = df.dropna(
        subset=["Timestamp"]
    )

    df = df.sort_values(
        "Timestamp"
    ).reset_index(drop=True)

    if df.empty:

        return pd.DataFrame(
            columns=output_columns
        )

    # Train baseline
    model = train_anomaly_model()

    # Rolling tracking by username, IP address, and user activity
    failed_times = {}
    ip_failed_times = {}
    ip_targeted_users = {}
    activity_times = {}

    # Output lists
    risk_scores = []

    risk_levels = []

    ai_anomalies = []

    ai_scores = []
    ip_failed_counts = []
    ip_targeted_counts = []
    ip_threat_flags = []

    reasons_list = []

    # ========================================
    # ANALYZE EACH EVENT
    # ========================================

    for row in df.to_dict(orient="records"):

        username = str(row["Username"])

        event = str(row["Event"]).upper()

        status = str(row["Status"]).upper()

        timestamp = row["Timestamp"]

        ip_address = str(row["IP Address"])

        # Initialize user tracking
        if username not in failed_times:

            failed_times[username] = []

        if username not in activity_times:

            activity_times[username] = []

        # ====================================
        # REMOVE OLD FAILED LOGIN RECORDS
        # ====================================

        failed_times[username] = [

            t for t in failed_times[username]

            if timedelta(0) <= timestamp - t
            <= timedelta(minutes=FAILED_LOGIN_WINDOW)

        ]

        # Record failed login
        if event == "LOGIN" and status == "FAILED":

            failed_times[username].append(
                timestamp
            )

        recent_failures = len(
            failed_times[username]
        )

        # ====================================
        # IP-BASED FAILED LOGIN MONITORING
        # ====================================

        normalized_ip = ip_address.strip()
        if normalized_ip.lower() in {"", "nan", "none", "unknown"}:
            normalized_ip = "Unknown"

        if normalized_ip not in ip_failed_times:
            ip_failed_times[normalized_ip] = []
            ip_targeted_users[normalized_ip] = []

        ip_failed_times[normalized_ip] = [
            t for t in ip_failed_times[normalized_ip]
            if timedelta(0) <= timestamp - t <= timedelta(minutes=FAILED_LOGIN_WINDOW)
        ]
        ip_targeted_users[normalized_ip] = [
            (t, u) for t, u in ip_targeted_users[normalized_ip]
            if timedelta(0) <= timestamp - t <= timedelta(minutes=FAILED_LOGIN_WINDOW)
        ]

        if event == "LOGIN" and status == "FAILED" and normalized_ip != "Unknown":
            ip_failed_times[normalized_ip].append(timestamp)
            ip_targeted_users[normalized_ip].append((timestamp, username))

        ip_recent_failures = len(ip_failed_times[normalized_ip])
        ip_recent_accounts = len({u for _, u in ip_targeted_users[normalized_ip]})
        ip_threat = (
            normalized_ip != "Unknown"
            and (ip_recent_failures >= IP_FAILED_LOGIN_THRESHOLD
                 or ip_recent_accounts >= IP_ACCOUNT_THRESHOLD)
        )

        # ====================================
        # ROLLING ACTIVITY MONITORING
        # ====================================

        activity_times[username] = [

            t for t in activity_times[username]

            if timedelta(0) <= timestamp - t
            <= timedelta(minutes=ACTIVITY_WINDOW)

        ]

        activity_times[username].append(
            timestamp
        )

        recent_activity_count = len(
            activity_times[username]
        )

        # ====================================
        # FEATURE EXTRACTION
        # ====================================

        hour = timestamp.hour

        is_failed = int(
            event == "LOGIN" and status == "FAILED"
        )

        features = np.array([

            recent_failures,

            is_failed,

            hour,

            recent_activity_count

        ], dtype=float)

        # ====================================
        # AI ANOMALY DETECTION
        # ====================================

        ai_anomaly, anomaly_score = detect_anomaly(
            features,
            model
        )

        # ====================================
        # RISK CALCULATION
        # ====================================

        risk = 0

        reasons = []

        # Rule 1: Failed login
        if event == "LOGIN" and status == "FAILED":

            risk += 30

            reasons.append(
                "Failed login attempt"
            )

        # Rule 2: Repeated failed login attempts
        if recent_failures >= 3:

            risk += 35

            if event == "LOGIN" and status == "FAILED":

                reasons.append(
                    "Possible brute-force login attack"
                )

            elif event == "LOGIN" and status == "SUCCESS":

                reasons.append(
                    "Successful login following repeated failures"
                )

        # Rule 3: Unusual login time
        if event == "LOGIN" and (
            hour < 6 or hour >= 23
        ):

            risk += 20

            reasons.append(
                "Login outside normal hours"
            )

        # Rule 4: Excessive activity in 10 minutes
        if recent_activity_count >= 8:

            risk += 10

            reasons.append(
                "Excessive activity within 10 minutes"
            )

        # Rule 5: Statistical anomaly
        if ai_anomaly:

            risk += 15

            reasons.append(
                "Statistical AI detector identified unusual activity"
            )

        # Rule 6: Multiple failed logins from the same source IP
        if ip_threat:
            risk += 35
            if ip_recent_accounts >= IP_ACCOUNT_THRESHOLD:
                reasons.append(
                    f"Suspicious IP: targeted {ip_recent_accounts} different accounts within 10 minutes"
                )
            else:
                reasons.append(
                    f"Possible IP-based brute-force attack: {ip_recent_failures} failed logins within 10 minutes"
                )

        # ====================================
        # FINAL RISK SCORE
        # ====================================

        risk = min(
            risk,
            MAX_RISK_SCORE
        )

        if risk >= HIGH_RISK_THRESHOLD:

            level = "High"

        elif risk >= MEDIUM_RISK_THRESHOLD:

            level = "Medium"

        else:

            level = "Low"

        # ====================================
        # SECURITY EXPLANATION
        # ====================================

        if not reasons:

            reasons.append(
                "No suspicious indicators detected"
            )

        reason = ", ".join(reasons)

        # ====================================
        # STORE ANALYSIS RESULTS
        # ====================================

        risk_scores.append(risk)

        risk_levels.append(level)

        ai_anomalies.append(
            bool(ai_anomaly)
        )

        ai_scores.append(
            anomaly_score
        )

        ip_failed_counts.append(ip_recent_failures)
        ip_targeted_counts.append(ip_recent_accounts)
        ip_threat_flags.append(bool(ip_threat))

        reasons_list.append(reason)

    # ========================================
    # VALIDATE OUTPUT LENGTHS
    # ========================================

    assert len(risk_scores) == len(df)

    assert len(risk_levels) == len(df)

    assert len(ai_anomalies) == len(df)

    assert len(ai_scores) == len(df)
    assert len(ip_failed_counts) == len(df)
    assert len(ip_targeted_counts) == len(df)
    assert len(ip_threat_flags) == len(df)

    assert len(reasons_list) == len(df)

    # ========================================
    # ADD RESULTS TO DATAFRAME
    # ========================================

    df["Risk Score"] = risk_scores

    df["Risk Level"] = risk_levels

    df["AI Anomaly"] = ai_anomalies

    df["AI Anomaly Score"] = ai_scores
    df["IP Failed Attempts"] = ip_failed_counts
    df["IP Targeted Accounts"] = ip_targeted_counts
    df["IP Threat"] = ip_threat_flags

    df["Reason"] = reasons_list

    # Latest activity first
    df = df.sort_values(
        "Timestamp",
        ascending=False
    ).reset_index(drop=True)

    return df
