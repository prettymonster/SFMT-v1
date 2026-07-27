"""
logger.py

Logging module for the Secure File Monitoring Tool (SFMT).
"""

from datetime import datetime

from config import (
    ACTIVITY_LOG,
    ALERT_LOG,
    QUARANTINE_LOG,
)


def write_log(log_file, message):
    """
    Write a timestamped message to the specified log file.
    """

    timestamp = datetime.now().isoformat(sep=" ", timespec="seconds")

    try:
        with open(log_file, "a", encoding="utf-8") as file:
            file.write(f"[{timestamp}] {message}\n")

    except OSError as error:
        print(f"[LOGGER ERROR] {error}")


def log_activity(activity):
    """
    Log file activity.
    """

    if isinstance(activity, dict):

        rules = ", ".join(activity["triggered_rules"])

        activity = (
            f"Event={activity['event']} | "
            f"File={activity['filepath']} | "
            f"SHA256={activity['hash']} | "
            f"Integrity Changed={activity['integrity_changed']} | "
            f"Risk={activity['risk_score']} | "
            f"Severity={activity['severity']} | "
            f"Rules=[{rules}]"
        )

    else:
        activity = str(activity)

    write_log(ACTIVITY_LOG, activity)


def log_alert(alert):
    """
    Log security alerts.
    """

    if isinstance(alert, dict):

        alert = (
            f"ALERT | "
            f"Severity={alert['severity']} | "
            f"Risk={alert['risk_score']} | "
            f"File={alert['filepath']}"
        )

    else:
        alert = str(alert)

    write_log(ALERT_LOG, alert)


def log_quarantine(quarantine):
    """
    Log quarantine actions.
    """

    if isinstance(quarantine, dict):

        quarantine = (
            f"QUARANTINED | "
            f"File={quarantine['filepath']} | "
            f"Severity={quarantine['severity']}"
        )

    else:
        quarantine = str(quarantine)

    write_log(QUARANTINE_LOG, quarantine)