import hmac
import os

import streamlit as st

from database import record_activity


def _get_credentials():
    # Read credentials from Streamlit secrets, then environment variables.
    # Do not put real passwords in this source file.
    username = None
    password = None

    try:
        auth_settings = st.secrets.get("auth", {})
        username = auth_settings.get("username")
        password = auth_settings.get("password")
    except Exception:
        # A local secrets file may not exist during initial setup.
        pass

    username = username or os.getenv("CYBERGUARD_USERNAME")
    password = password or os.getenv("CYBERGUARD_PASSWORD")
    return username, password


def login(username, password):
    configured_username, configured_password = _get_credentials()

    if not configured_username or not configured_password:
        st.error(
            "Administrator credentials are not configured. "
            "Add them to Streamlit secrets before signing in."
        )
        return False

    username_matches = hmac.compare_digest(
        str(username or ""), str(configured_username)
    )
    password_matches = hmac.compare_digest(
        str(password or ""), str(configured_password)
    )

    if username_matches and password_matches:
        record_activity(username, "LOGIN", "SUCCESS")
        return True

    record_activity(username or "unknown", "LOGIN", "FAILED")
    return False


def logout(username):
    record_activity(username, "LOGOUT", "SUCCESS")
