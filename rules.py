#                     #    event-based + file-based     #
"""
rules.py

Rule engine for the Secure File Monitoring Tool (SFMT).
Evaluates a file against predefined security rules.
"""

import os
import re
from pathlib import Path

from config import (
    EXECUTABLE_EXTENSIONS,
    SUSPICIOUS_EXTENSIONS,
    SUSPICIOUS_KEYWORDS,
    SENSITIVE_FOLDERS,
)


def executable_extension(file_path):
    """
    Rule: Executable file detected.
    """

    extension = Path(file_path).suffix.lower()

    if extension in EXECUTABLE_EXTENSIONS:
        return {
            "matched": True,
            "rule": "Executable Extension",
            "score": 30,
            "reason": "Executable file detected."
        }

    return {"matched": False}


def double_extension(file_path):
    """
    Rule: Detects files like invoice.pdf.exe
    """

    filename = Path(file_path).name.lower()

    pattern = (
        r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|"
        r"jpg|jpeg|png|gif|txt|zip)"
        r"\.(exe|scr|bat|cmd|com|msi|ps1)$"
    )

    if re.search(pattern, filename):
        return {
            "matched": True,
            "rule": "Double Extension",
            "score": 40,
            "reason": "Double extension detected."
        }

    return {"matched": False}


def suspicious_extension(file_path):
    """
    Rule: Suspicious extension.
    """

    extension = Path(file_path).suffix.lower()

    if extension in SUSPICIOUS_EXTENSIONS:
        return {
            "matched": True,
            "rule": "Suspicious Extension",
            "score": 40,
            "reason": "Suspicious file extension."
        }

    return {"matched": False}


def random_filename(file_path):
    """
    Rule: Random-looking filename.
    """

    filename = Path(file_path).stem

    if re.fullmatch(r"[A-Za-z0-9]{10,}", filename):
        return {
            "matched": True,
            "rule": "Random Filename",
            "score": 25,
            "reason": "Filename appears randomly generated."
        }

    return {"matched": False}


def long_filename(file_path):
    """
    Rule: Very long filename.
    """

    filename = Path(file_path).name

    if len(filename) > 100:
        return {
            "matched": True,
            "rule": "Long Filename",
            "score": 10,
            "reason": "Filename exceeds 100 characters."
        }

    return {"matched": False}


def suspicious_keyword(file_path):
    """
    Rule: Suspicious keyword in filename.
    """

    filename = Path(file_path).name.lower()

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in filename:
            return {
                "matched": True,
                "rule": "Suspicious Keyword",
                "score": 20,
                "reason": f"Keyword '{keyword}' detected."
            }

    return {"matched": False}


def hidden_file(file_path):
    """
    Rule: Hidden file (Linux-style).
    """

    filename = Path(file_path).name

    if filename.startswith("."):
        return {
            "matched": True,
            "rule": "Hidden File",
            "score": 20,
            "reason": "Hidden file detected."
        }

    return {"matched": False}


def executable_in_sensitive_folder(file_path):
    """
    Rule: Executable located in a sensitive folder.
    """

    extension = Path(file_path).suffix.lower()

    if extension not in EXECUTABLE_EXTENSIONS:
        return {"matched": False}

    path = str(Path(file_path).resolve()).lower()

    for folder in SENSITIVE_FOLDERS:
        if folder in path:
            return {
                "matched": True,
                "rule": "Sensitive Folder",
                "score": 35,
                "reason": f"Executable found in '{folder}'."
            }

    return {"matched": False}


def zero_byte_executable(file_path):
    """
    Rule: Zero-byte executable.
    """

    extension = Path(file_path).suffix.lower()

    if extension not in EXECUTABLE_EXTENSIONS:
        return {"matched": False}

    try:
        if os.path.getsize(file_path) == 0:
            return {
                "matched": True,
                "rule": "Zero-byte Executable",
                "score": 20,
                "reason": "Executable file has zero size."
            }

    except OSError:
        pass

    return {"matched": False}


RULES = [
    executable_extension,
    double_extension,
    suspicious_extension,
    random_filename,
    long_filename,
    suspicious_keyword,
    hidden_file,
    executable_in_sensitive_folder,
    zero_byte_executable,
]







