
import streamlit as st
import pandas as pd
import plotly.express as px
import hashlib

from database import (initialize_database, get_all_logs, save_security_alerts, get_security_alerts, acknowledge_security_alert)
from auth import login, logout
from analyzer import analyze_logs


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="CyberGuard AI | Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==========================================
# BLUE CYBERSECURITY THEME
# ==========================================

st.markdown("""
<style>

.stApp {
    background: linear-gradient(
        135deg,
        #071426 0%,
        #0B1D35 55%,
        #102B4C 100%
    );
    color: #EAF4FF;
}

[data-testid="stSidebar"] {
    background: #08182C;
    border-right: 1px solid #173B60;
}

h1, h2, h3 {
    color: #EAF4FF !important;
}

p, label {
    color: #B9D0E8;
}

div[data-testid="stMetric"] {
    background: #102B49;
    border: 1px solid #1B527C;
    padding: 18px;
    border-radius: 12px;
}

div[data-testid="stMetricLabel"] {
    color: #9CC7EA !important;
}

div[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
}

div.stButton > button {
    background: #0877C9;
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: 600;
}

div.stButton > button:hover {
    background: #1598ED;
    color: white;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #205078;
    border-radius: 10px;
}

section[data-testid="stSidebar"] button {
    border-radius: 8px;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# INITIALIZE DATABASE
# ==========================================

initialize_database()


# ==========================================
# SESSION STATE
# ==========================================

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False


# ==========================================
# LOGIN SCREEN
# ==========================================

if not st.session_state.logged_in:

    st.markdown(
        "<h1 style='text-align:center;color:#38BDF8;'>"
        "🛡️ CYBERGUARD AI</h1>",
        unsafe_allow_html=True
    )

    st.markdown(
        "<p style='text-align:center;'>"
        "Intelligent Cybersecurity Monitoring Platform"
        "</p>",
        unsafe_allow_html=True
    )

    st.divider()

    left, center, right = st.columns([1, 1.2, 1])

    with center:

        st.subheader("Secure Administrator Login")

        username = st.text_input("Username")

        password = st.text_input(
            "Password",
            type="password"
        )

        if st.button("Sign In", use_container_width=True):

            if login(username, password):

                st.session_state.logged_in = True
                st.session_state.username = username

                st.rerun()

            else:

                st.error("Invalid username or password")

        st.caption(
            "Authorized demonstration access only."
        )


# ==========================================
# MAIN SECURITY DASHBOARD
# ==========================================

else:

    # SIDEBAR

    with st.sidebar:

        st.markdown(
            "<h2 style='color:#38BDF8;'>🛡️ CYBERGUARD AI</h2>",
            unsafe_allow_html=True
        )

        st.caption("Security Operations Center")

        st.divider()

        st.write(
            f"👤 Administrator: **{st.session_state.username}**"
        )

        st.write("🟢 Monitoring system active")

        refresh = st.button(
            "🔄 Refresh Dashboard",
            use_container_width=True
        )

        if refresh:
            st.rerun()

        st.divider()

        st.subheader("Dashboard Filters")

    # ======================================
    # CSV LOG UPLOAD
    # ======================================

    st.subheader("📂 Import Security Logs")
    st.caption(
        "Upload a CSV file to analyze external security events. "
        "Uploaded records are analyzed for this session and are not saved to SQLite."
    )

    uploaded_file = st.file_uploader(
        "Choose a security log CSV file",
        type=["csv"],
        help=(
            "Required columns: Username, Event, Status, Timestamp. "
            "Optional columns: ID and IP Address."
        ),
        key="security_log_csv"
    )

    uploaded_logs_df = None

    if uploaded_file is not None:
        try:
            raw_upload = pd.read_csv(uploaded_file)
            # Normalize column names to make CSV headers more tolerant.
            normalized_headers = {
                str(column).strip().lower().replace("_", " ").replace("-", " "): column
                for column in raw_upload.columns
            }

            aliases = {
                "username": ["username", "user", "user name"],
                "event": ["event", "event type", "activity", "action"],
                "status": ["status", "result", "login status"],
                "timestamp": ["timestamp", "time", "date", "datetime"],
                "ip address": ["ip address", "ip", "source ip", "source address"],
                "id": ["id", "log id", "event id"]
            }

            rename_map = {}
            for standard_name, possible_names in aliases.items():
                for possible_name in possible_names:
                    if possible_name in normalized_headers:
                        rename_map[normalized_headers[possible_name]] = standard_name
                        break

            upload_df = raw_upload.rename(columns=rename_map)

            required_columns = ["username", "event", "status", "timestamp"]
            missing_columns = [
                column for column in required_columns if column not in upload_df.columns
            ]

            if missing_columns:
                st.error(
                    "CSV is missing required columns: "
                    + ", ".join(missing_columns)
                    + ". Required: Username, Event, Status, Timestamp."
                )
            elif upload_df.empty:
                st.warning("The uploaded CSV contains no records.")
            else:
                if "id" not in upload_df.columns:
                    upload_df.insert(0, "id", range(1, len(upload_df) + 1))
                if "ip address" not in upload_df.columns:
                    upload_df["ip address"] = "Unknown"

                upload_df = upload_df[
                    ["id", "username", "event", "status", "ip address", "timestamp"]
                ].copy()

                upload_df.columns = [
                    "ID", "Username", "Event", "Status", "IP Address", "Timestamp"
                ]

                for column in ["Username", "Event", "Status", "IP Address"]:
                    upload_df[column] = upload_df[column].fillna("").astype(str).str.strip()

                upload_df["Event"] = upload_df["Event"].str.upper()
                upload_df["Status"] = upload_df["Status"].str.upper()
                upload_df["Timestamp"] = pd.to_datetime(
                    upload_df["Timestamp"], errors="coerce"
                )

                valid_events = {"LOGIN", "LOGOUT"}
                valid_statuses = {"SUCCESS", "FAILED"}
                invalid_mask = (
                    upload_df["Username"].eq("")
                    | upload_df["Timestamp"].isna()
                    | ~upload_df["Event"].isin(valid_events)
                    | ~upload_df["Status"].isin(valid_statuses)
                )

                invalid_count = int(invalid_mask.sum())
                upload_df = upload_df.loc[~invalid_mask].copy()

                if invalid_count:
                    st.warning(
                        f"Skipped {invalid_count} invalid row(s). "
                        "Check timestamps, usernames, event names and statuses."
                    )

                if upload_df.empty:
                    st.error("No valid log records were found in this CSV.")
                else:
                    # Convert to the tuple format expected by analyze_logs().
                    uploaded_records = list(
                        upload_df.itertuples(index=False, name=None)
                    )
                    uploaded_logs_df = analyze_logs(uploaded_records)
                    st.success(
                        f"Successfully loaded {len(uploaded_logs_df)} valid log record(s)."
                    )
                    with st.expander("Preview uploaded records"):
                        st.dataframe(uploaded_logs_df, use_container_width=True)

        except Exception as error:
            st.error(f"Unable to read this CSV file: {error}")

    data_source = st.radio(
        "Dashboard data source",
        ["Database activity", "Uploaded CSV"],
        horizontal=True,
        disabled=uploaded_logs_df is None,
        key="dashboard_data_source"
    )

    # RETRIEVE DATABASE LOGS OR USE THE UPLOADED CSV

    if data_source == "Uploaded CSV" and uploaded_logs_df is not None:
        df = uploaded_logs_df.copy()
    else:
        logs = get_all_logs()
        df = analyze_logs(logs)

    if not df.empty:

        df["Timestamp"] = pd.to_datetime(
            df["Timestamp"],
            errors="coerce"
        )

        df = df.dropna(
            subset=["Timestamp"]
        )

    # ======================================
    # HEADER
    # ======================================

    st.markdown(
        """
        <h1 style='color:#38BDF8;'>
        🛡️ Cybersecurity Command Center
        </h1>
        <p style='color:#A8C9E8;'>
        AI-Powered User Activity & Threat Monitoring
        </p>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    if df.empty:

        st.info(
            "No security activity available. "
            "Generate login activity to begin monitoring."
        )

    else:

        # ==================================
        # SIDEBAR FILTERS
        # ==================================

        min_date = df["Timestamp"].dt.date.min()
        max_date = df["Timestamp"].dt.date.max()

        with st.sidebar:

            date_range = st.date_input(
                "Date Range",
                value=(min_date, max_date),
                min_value=min_date,
                max_value=max_date
            )

            usernames = sorted(
                df["Username"].dropna().unique().tolist()
            )

            selected_users = st.multiselect(
                "Select Users",
                usernames,
                default=usernames
            )

            risk_options = ["Low", "Medium", "High"]

            selected_risks = st.multiselect(
                "Risk Levels",
                risk_options,
                default=risk_options
            )

            selected_status = st.selectbox(
                "Login Status",
                ["All", "SUCCESS", "FAILED"]
            )

        # ==================================
        # APPLY FILTERS
        # ==================================

        filtered_df = df.copy()

        if isinstance(date_range, (tuple, list)):

            if len(date_range) == 2:

                filtered_df = filtered_df[
                    (filtered_df["Timestamp"].dt.date >= date_range[0]) &
                    (filtered_df["Timestamp"].dt.date <= date_range[1])
                ]

        elif date_range:

            filtered_df = filtered_df[
                filtered_df["Timestamp"].dt.date == date_range
            ]

        filtered_df = filtered_df[
            filtered_df["Username"].isin(selected_users)
        ]

        filtered_df = filtered_df[
            filtered_df["Risk Level"].isin(selected_risks)
        ]

        if selected_status != "All":

            filtered_df = filtered_df[
                filtered_df["Status"] == selected_status
            ]

        # ==================================
        # SECURITY OVERVIEW
        # ==================================

        st.subheader("📊 Security Overview")

        total = len(filtered_df)

        successful = len(
            filtered_df[
                (filtered_df["Event"] == "LOGIN") &
                (filtered_df["Status"] == "SUCCESS")
            ]
        )

        failed = len(
            filtered_df[
                filtered_df["Status"] == "FAILED"
            ]
        )

        high_risk = len(
            filtered_df[
                filtered_df["Risk Level"] == "High"
            ]
        )

        medium_risk = len(
            filtered_df[
                filtered_df["Risk Level"] == "Medium"
            ]
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Total Activities",
            total
        )

        col2.metric(
            "Successful Logins",
            successful
        )

        col3.metric(
            "Failed Logins",
            failed
        )

        col4.metric(
            "High Risk Events",
            high_risk
        )

        # ==================================
        # SECURITY POSTURE
        # ==================================

        st.divider()

        st.subheader("🎯 Security Posture")

        average_risk = (
            filtered_df["Risk Score"].mean()
            if not filtered_df.empty else 0
        )

        posture = max(
            0,
            round(100 - average_risk)
        )

        p1, p2, p3 = st.columns(3)

        p1.metric(
            "Risk-Adjusted Score",
            f"{posture}/100",
            help="Illustrative score calculated as 100 minus average event risk."
        )

        p2.metric(
            "Medium Risk Events",
            medium_risk
        )

        p3.metric(
            "AI Anomalies",
            int(filtered_df["AI Anomaly"].sum())
        )

        st.progress(
            posture / 100,
            text=f"Illustrative security posture: {posture}%"
        )

        st.caption(
            "This is a demonstration metric, not a validated "
            "measure of actual system security."
        )

        # ==================================
        # IP-BASED THREAT INTELLIGENCE
        # ==================================

        st.divider()
        st.subheader("🌐 IP-Based Threat Intelligence")
        ip_threats = filtered_df[filtered_df["IP Threat"] == True].copy()
        ip_col1, ip_col2 = st.columns(2)
        ip_col1.metric("Suspicious IP Events", len(ip_threats))
        unique_suspicious_ips = (
            ip_threats["IP Address"].nunique()
            if not ip_threats.empty else 0
        )
        ip_col2.metric("Unique Suspicious IPs", unique_suspicious_ips)

        if not ip_threats.empty:
            ip_summary = (
                ip_threats.groupby("IP Address", dropna=False)
                .agg(
                    Flagged_Events=("ID", "count"),
                    Max_Failed_Attempts=("IP Failed Attempts", "max"),
                    Accounts_Targeted=("IP Targeted Accounts", "max"),
                    Highest_Risk_Score=("Risk Score", "max")
                )
                .reset_index()
                .sort_values(["Highest_Risk_Score", "Flagged_Events"], ascending=False)
            )
            st.warning("Potentially abusive source IP activity detected. Verify these findings before taking action.")
            st.dataframe(ip_summary, use_container_width=True, hide_index=True)
        else:
            st.success("No IP-based brute-force pattern detected in the selected records.")

        # ==================================
        # SECURITY ALERTS & INCIDENT QUEUE
        # ==================================

        st.divider()
        st.subheader("🔔 Security Alerts & Incident Queue")
        st.caption(
            "Alerts and administrator acknowledgements are stored permanently in SQLite."
        )

        all_alert_source = df[
            (df["Risk Level"] == "High") |
            (df["IP Threat"].fillna(False).astype(bool))
        ].copy()
        alert_source = filtered_df[
            (filtered_df["Risk Level"] == "High") |
            (filtered_df["IP Threat"].fillna(False).astype(bool))
        ].copy()

        def make_alert_records(source_df, source_name):
            records = []
            for _, row in source_df.iterrows():
                identity = "|".join([
                    source_name, str(row.get("ID", "")),
                    str(row.get("Username", "")), str(row.get("Event", "")),
                    str(row.get("Status", "")), str(row.get("IP Address", "")),
                    str(row.get("Timestamp", ""))
                ])
                alert_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
                score = int(row.get("Risk Score", 0))
                records.append({
                    "alert_id": alert_id,
                    "source": source_name,
                    "username": row.get("Username", ""),
                    "event": row.get("Event", ""),
                    "status": row.get("Status", ""),
                    "ip_address": row.get("IP Address", ""),
                    "event_timestamp": str(row.get("Timestamp", "")),
                    "risk_score": score,
                    "severity": "Critical" if score >= 80 else "High",
                    "reason": row.get("Reason", "")
                })
            return records

        source_name = data_source
        save_security_alerts(make_alert_records(all_alert_source, source_name))

        if not alert_source.empty:
            visible_records = make_alert_records(alert_source, source_name)
            persisted_rows = get_security_alerts(
                [record["alert_id"] for record in visible_records]
            )
            persisted_by_id = {record["alert_id"]: record for record in persisted_rows}

            alert_source["Alert ID"] = [r["alert_id"] for r in visible_records]
            alert_source["Severity"] = [
                persisted_by_id[r["alert_id"]]["severity"] for r in visible_records
            ]
            alert_source["Alert Status"] = [
                persisted_by_id[r["alert_id"]]["alert_status"] for r in visible_records
            ]
            alert_source["Acknowledged By"] = [
                persisted_by_id[r["alert_id"]]["acknowledged_by"] or ""
                for r in visible_records
            ]
            alert_source["Acknowledged At"] = [
                persisted_by_id[r["alert_id"]]["acknowledged_at"] or ""
                for r in visible_records
            ]

            open_alerts = alert_source[alert_source["Alert Status"] == "Open"]
            acknowledged_count = int((alert_source["Alert Status"] == "Acknowledged").sum())

            alert_metric1, alert_metric2, alert_metric3 = st.columns(3)
            alert_metric1.metric("Total Alerts", len(alert_source))
            alert_metric2.metric("Open Alerts", len(open_alerts))
            alert_metric3.metric("Acknowledged", acknowledged_count)

            if not open_alerts.empty:
                st.error(f"{len(open_alerts)} alert(s) still require administrator review.")
                alert_options = open_alerts["Alert ID"].tolist()

                def alert_label(alert_id):
                    row = open_alerts.loc[open_alerts["Alert ID"] == alert_id].iloc[0]
                    return (
                        f"{row['Severity']} | {row['Username']} | "
                        f"{row['IP Address']} | Risk {row['Risk Score']} | {row['Timestamp']}"
                    )

                selected_alert_id = st.selectbox(
                    "Select an alert to acknowledge", alert_options,
                    format_func=alert_label, key="selected_security_alert"
                )
                if st.button("✓ Acknowledge Selected Alert", key="acknowledge_alert_button"):
                    updated = acknowledge_security_alert(
                        selected_alert_id, st.session_state.username
                    )
                    if updated:
                        st.success("Alert acknowledgement saved permanently.")
                    else:
                        st.info("This alert was already acknowledged.")
                    st.rerun()
            else:
                st.success("All displayed alerts have been acknowledged.")

            display_columns = [
                "Severity", "Alert Status", "Username", "Event", "Status",
                "IP Address", "Timestamp", "Risk Score", "Reason",
                "Acknowledged By", "Acknowledged At"
            ]
            st.dataframe(
                alert_source[display_columns].sort_values(
                    ["Risk Score", "Timestamp"], ascending=[False, False]
                ),
                use_container_width=True, hide_index=True
            )
            alert_csv = alert_source[display_columns].to_csv(index=False).encode("utf-8")
            st.download_button(
                "Download Incident Alert Report", data=alert_csv,
                file_name="cyberguard_incident_alerts.csv", mime="text/csv",
                key="download_incident_alerts"
            )
        else:
            st.success("No high-risk or IP-based alerts in the selected filters.")

        with st.expander("📚 View Persistent Alert History"):
            history_rows = get_security_alerts()
            if history_rows:
                history_df = pd.DataFrame(history_rows).rename(columns={
                    "alert_id": "Alert ID", "source": "Source",
                    "username": "Username", "event": "Event",
                    "status": "Event Status", "ip_address": "IP Address",
                    "event_timestamp": "Event Timestamp", "risk_score": "Risk Score",
                    "severity": "Severity", "reason": "Reason",
                    "alert_status": "Alert Status", "created_at": "Recorded At",
                    "acknowledged_by": "Acknowledged By",
                    "acknowledged_at": "Acknowledged At"
                })
                st.dataframe(history_df, use_container_width=True, hide_index=True)
                history_csv = history_df.to_csv(index=False).encode("utf-8")
                st.download_button(
                    "Download Complete Alert History", data=history_csv,
                    file_name="cyberguard_persistent_alert_history.csv",
                    mime="text/csv", key="download_persistent_alert_history"
                )
            else:
                st.info("No alerts have been stored yet.")

        # ==================================
        # THREAT ALERTS
        # ==================================

        st.divider()

        st.subheader("🚨 Threat Monitoring Center")

        threats = filtered_df[
            filtered_df["Risk Level"] == "High"
        ]

        if not threats.empty:

            st.error(
                f"⚠️ {len(threats)} high-risk events require investigation."
            )

            st.dataframe(
                threats[
                    [
                        "Username",
                        "Event",
                        "Status",
                        "Timestamp",
                        "IP Address",
                        "Risk Score",
                        "IP Failed Attempts",
                        "IP Targeted Accounts",
                        "Reason"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

        else:

            st.success(
                "No high-risk events in the selected filters."
            )

        # ==================================
        # RISK DISTRIBUTION
        # ==================================

        st.divider()

        st.subheader("📈 Risk Analytics")

        risk_counts = (
            filtered_df["Risk Level"]
            .value_counts()
            .reindex(
                ["Low", "Medium", "High"],
                fill_value=0
            )
            .reset_index()
        )

        risk_counts.columns = [
            "Risk Level",
            "Count"
        ]

        c1, c2 = st.columns(2)

        with c1:

            fig_risk = px.pie(
                risk_counts,
                names="Risk Level",
                values="Count",
                hole=0.55,
                title="Risk Distribution",
                color="Risk Level",
                color_discrete_map={
                    "Low": "#22C55E",
                    "Medium": "#FACC15",
                    "High": "#EF4444"
                }
            )

            fig_risk.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)"
            )

            st.plotly_chart(
                fig_risk,
                use_container_width=True
            )

        with c2:

            fig_bar = px.bar(
                risk_counts,
                x="Risk Level",
                y="Count",
                color="Risk Level",
                title="Risk Level Comparison",
                color_discrete_map={
                    "Low": "#22C55E",
                    "Medium": "#FACC15",
                    "High": "#EF4444"
                }
            )

            fig_bar.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)"
            )

            st.plotly_chart(
                fig_bar,
                use_container_width=True
            )

        # ==================================
        # LOGIN ACTIVITY TREND
        # ==================================

        st.divider()

        st.subheader("📉 Login Activity Trends")

        login_df = filtered_df[
            filtered_df["Event"] == "LOGIN"
        ].copy()

        if not login_df.empty:

            login_df["Time Interval"] = (
                login_df["Timestamp"].dt.floor("10min")
            )

            trend = (
                login_df.groupby(
                    ["Time Interval", "Status"]
                )
                .size()
                .reset_index(name="Count")
            )

            fig_trend = px.line(
                trend,
                x="Time Interval",
                y="Count",
                color="Status",
                markers=True,
                title="Successful vs Failed Login Activity",
                color_discrete_map={
                    "SUCCESS": "#22C55E",
                    "FAILED": "#EF4444"
                }
            )

            fig_trend.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis_title="Time",
                yaxis_title="Login Count"
            )

            st.plotly_chart(
                fig_trend,
                use_container_width=True
            )

        else:

            st.info(
                "No login activity available for the selected filters."
            )

        # ==================================
        # RISK SCORE TREND
        # ==================================

        st.subheader("🧠 AI Risk Score Timeline")

        risk_timeline = filtered_df.sort_values(
            "Timestamp"
        ).copy()

        if not risk_timeline.empty:

            fig_score = px.line(
                risk_timeline,
                x="Timestamp",
                y="Risk Score",
                color="Risk Level",
                markers=True,
                hover_data=[
                    "Username",
                    "Event",
                    "Reason"
                ],
                title="Risk Score Over Time",
                color_discrete_map={
                    "Low": "#22C55E",
                    "Medium": "#FACC15",
                    "High": "#EF4444"
                }
            )

            fig_score.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                yaxis_range=[0, 100]
            )

            st.plotly_chart(
                fig_score,
                use_container_width=True
            )

        # ==================================
        # AI ANOMALY ANALYSIS
        # ==================================

        st.divider()

        st.subheader("🤖 AI Anomaly Detection")

        anomalies = filtered_df[
            filtered_df["AI Anomaly"] == True
        ]

        a1, a2 = st.columns(2)

        a1.metric(
            "Unusual Activities",
            len(anomalies)
        )

        a2.metric(
            "Total Analyzed Activities",
            len(filtered_df)
        )

        if not anomalies.empty:

            st.dataframe(
                anomalies[
                    [
                        "Username",
                        "Event",
                        "Status",
                        "AI Anomaly Score",
                        "Risk Score",
                        "Reason"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

        else:

            st.success(
                "No statistical anomalies detected in this selection."
            )

        st.caption(
            "Anomaly detection uses statistical deviation analysis "
            "with a simulated normal-activity baseline."
        )

        # ==================================
        # COMPLETE ACTIVITY INVESTIGATION
        # ==================================

        st.divider()

        st.subheader("🔍 Security Event Investigation")

        search_user = st.text_input(
            "Search username or IP address"
        )

        investigation_df = filtered_df.copy()

        if search_user:

            investigation_df = investigation_df[
                investigation_df["Username"].str.contains(
                    search_user,
                    case=False,
                    na=False
                ) |
                investigation_df["IP Address"].str.contains(
                    search_user,
                    case=False,
                    na=False
                )
            ]

        st.write(
            f"Showing {len(investigation_df)} security events"
        )

        st.dataframe(
            investigation_df,
            use_container_width=True,
            hide_index=True
        )

        # ==================================
        # CSV REPORT EXPORT
        # ==================================

        st.divider()

        st.subheader("📥 Security Reports")

        csv_data = investigation_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            label="Download Filtered Security Report",
            data=csv_data,
            file_name="cybersecurity_analysis_report.csv",
            mime="text/csv",
            use_container_width=True
        )

    # ======================================
    # LOGOUT
    # ======================================

    st.divider()

    if st.button("🔒 Secure Logout"):

        logout(st.session_state.username)

        st.session_state.logged_in = False

        st.rerun()

    st.caption(
        "CyberGuard AI | Academic Mini Project | "
        "AI-Based Cybersecurity Log Analysis"
    )
