"""
analyzer.py

Central analysis engine for the Secure File Monitoring Tool (SFMT).
"""

import hashing
import integrity
import rules
import logger
import alerts
import quarantine

from config import RISK_LEVELS


def calculate_risk_score(triggered_rules: list) -> int:
    """
    Calculate the total risk score.
    """

    return sum(rule["score"] for rule in triggered_rules)


def get_severity(score: int) -> str:
    """
    Determine severity based on the total risk score.
    """

    for severity, (minimum, maximum) in RISK_LEVELS.items():
        if minimum <= score <= maximum:
            return severity

    return "Unknown"


def analyze(file_path: str, event_type: str) -> dict:
    """
    Analyze a file event.

    Args:
        file_path: Path of the file.
        event_type: Created, Modified, Deleted or Moved.

    Returns:
        Dictionary containing analysis results.
    """

    file_hash = hashing.generate_hash(file_path)

    if file_hash is None:
        return {
            "filepath": file_path,
            "event": event_type,
            "error": "Unable to generate file hash."
        }

    integrity_changed = integrity.check_integrity(
        file_path,
        file_hash
    )

    triggered_rules = []

    for rule in rules.RULES:

        result = rule(file_path)

        if result.get("matched"):
            triggered_rules.append(result)

    if integrity_changed:
        triggered_rules.append({
            "matched": True,
            "rule": "Integrity Changed",
            "score": 20,
            "reason": "File hash changed."
        })

    risk_score = calculate_risk_score(triggered_rules)

    severity = get_severity(risk_score)

    analysis_result = {
        "filepath": file_path,
        "event": event_type,
        "hash": file_hash,
        "integrity_changed": integrity_changed,
        "risk_score": risk_score,
        "severity": severity,
        "triggered_rules": [
            rule["rule"] for rule in triggered_rules
        ]
    }

    logger.log_activity(analysis_result)

    alerts.send_alert(analysis_result)

    if severity in ("Highly Suspicious", "Critical"):
        quarantine.quarantine_file(
            file_path,
            severity
        )

    return analysis_result




