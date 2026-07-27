"""
alerts.py

Alerting module for the Secure File Monitoring Tool (SFMT).
"""

from logger import log_alert
from colorama import Fore, Style, init
init(autoreset=True)

ALERT_LEVELS = {
    "Suspicious",
    "Highly Suspicious",
    "Critical",
}


# def send_alert(result: dict) -> None:
#     """
#     Send an alert for suspicious activities.

#     Args:
#         result: Analysis result returned by analyzer.py
#     """

#     severity = result.get("severity", "Safe")

#     if severity not in ALERT_LEVELS:
#         return

#     rules = ", ".join(result.get("triggered_rules", []))

#     alert_message = (
#         "\n"
#         "========== SECURITY ALERT ==========\n"
#         f"Severity : {severity}\n"
#         f"Risk     : {result['risk_score']}\n"
#         f"Event    : {result['event']}\n"
#         f"File     : {result['filepath']}\n"
#         f"Rules    : {rules}\n"
#         "===================================="
#     )

#     print(alert_message)

#     log_alert(result)

def send_alert(result: dict) -> None:
    """
    Send an alert for suspicious activities.
    """

    severity = result.get("severity", "Safe")

    if severity not in ALERT_LEVELS:
        return

    severity_colors = {
        "Safe": Fore.GREEN,
        "Low Risk": Fore.BLUE,
        "Suspicious": Fore.YELLOW,
        "Highly Suspicious": Fore.RED,
        "Critical": Fore.MAGENTA,
    }

    severity_color = severity_colors.get(severity, Fore.WHITE)

    rules = ", ".join(result.get("triggered_rules", []))

    print("\n========== SECURITY ALERT ==========")
    print(f"Severity : {severity_color}{severity}{Style.RESET_ALL}")
    print(f"Risk     : {result['risk_score']}")
    print(f"Event    : {result['event']}")
    print(f"File     : {result['filepath']}")
    print(f"Rules    : {Fore.CYAN}{rules}{Style.RESET_ALL}")
    print("====================================\n")

    log_alert(result)