"""
config.py

Configuration settings for the Secure File Monitoring Tool (SFMT).
"""

from pathlib import Path


# --------------------------------------------------
# Project Directories
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

LOG_DIR = BASE_DIR / "logs"
QUARANTINE_DIR = BASE_DIR / "quarantine"
DATABASE_DIR = BASE_DIR / "database"


# --------------------------------------------------
# Database Files
# --------------------------------------------------

INTEGRITY_DB = DATABASE_DIR / "integrity.json"


# --------------------------------------------------
# Log Files
# --------------------------------------------------

ACTIVITY_LOG = LOG_DIR / "activity.log"
ALERT_LOG = LOG_DIR / "alert.log"
QUARANTINE_LOG = LOG_DIR / "quarantine.log"


# --------------------------------------------------
# Folder to Monitor
# --------------------------------------------------

# WATCH_FOLDER = BASE_DIR / "watched_folder"


# --------------------------------------------------
# Ignore Files / Folders
# --------------------------------------------------

IGNORE_FILES = {
    "__pycache__",
    ".git",
    ".idea",
    ".vscode",
    "logs",
    "database",
    "quarantine",
}


# --------------------------------------------------
# Executable Extensions
# --------------------------------------------------

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".msi",
    ".ps1",
}


# --------------------------------------------------
# Suspicious Extensions
# --------------------------------------------------

SUSPICIOUS_EXTENSIONS = {
    ".vbs",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".pif",
    ".jar",
}


# --------------------------------------------------
# Suspicious Keywords
# --------------------------------------------------

SUSPICIOUS_KEYWORDS = {
    "crack",
    "keygen",
    "loader",
    "payload",
    "backdoor",
    "ransom",
    "hacktool",
    "miner",
}


# --------------------------------------------------
# Sensitive Folders
# --------------------------------------------------

SENSITIVE_FOLDERS = {
    "temp",
    "appdata",
    "startup",
    "system32",
    "windows",
}


# --------------------------------------------------
# Risk Thresholds
# --------------------------------------------------

RISK_LEVELS = {
    "Safe": (0, 19),
    "Info": (20, 39),
    "Suspicious": (40, 59),
    "Highly Suspicious": (60, 79),
    "Critical": (80, float("inf")),
}


# --------------------------------------------------
# Create Required Directories
# --------------------------------------------------

LOG_DIR.mkdir(exist_ok=True)
DATABASE_DIR.mkdir(exist_ok=True)
QUARANTINE_DIR.mkdir(exist_ok=True)
# WATCH_FOLDER.mkdir(exist_ok=True)