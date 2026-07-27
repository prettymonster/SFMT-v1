"""
quarantine.py

Quarantine module for the Secure File Monitoring Tool (SFMT).
"""

import shutil
from datetime import datetime
from pathlib import Path

from config import QUARANTINE_DIR
from logger import log_quarantine


def quarantine_file(file_path: str | Path, severity: str) -> bool:
    """
    Move a suspicious file to the quarantine directory.

    Args:
        file_path: Path to the suspicious file.
        severity: Severity level assigned by analyzer.py

    Returns:
        True  -> File successfully quarantined.
        False -> Quarantine failed.
    """

    file_path = Path(file_path)

    if not file_path.exists():
        return False

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    destination = (
        QUARANTINE_DIR /
        f"{timestamp}_{file_path.name}"
    )

    try:
        shutil.move(str(file_path), str(destination))

        log_quarantine({
            "filepath": str(destination),
            "severity": severity
        })

        return True

    except (PermissionError, FileNotFoundError, OSError):
        return False
