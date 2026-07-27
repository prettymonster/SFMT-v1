"""
integrity.py

Maintains the integrity database by storing and comparing
SHA-256 hashes of monitored files.
"""

import json
from pathlib import Path

from config import INTEGRITY_DB


def load_database() -> dict:
    """
    Load the integrity database.

    Returns:
        Dictionary containing stored file hashes.
    """

    if not INTEGRITY_DB.exists():
        return {}

    try:
        with INTEGRITY_DB.open("r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError):
        return {}


def save_database(database: dict) -> None:
    """
    Save the integrity database.
    """

    try:
        with INTEGRITY_DB.open("w", encoding="utf-8") as file:
            json.dump(database, file, indent=4)

    except OSError:
        pass


def get_previous_hash(file_path: str | Path) -> str | None:
    """
    Get the previously stored hash of a file.
    """

    database = load_database()
    file_path = str(Path(file_path).resolve())

    return database.get(file_path)


def update_hash(file_path: str | Path, current_hash: str) -> None:
    """
    Update the stored hash of a file.
    """

    database = load_database()
    file_path = str(Path(file_path).resolve())

    database[file_path] = current_hash

    save_database(database)


def check_integrity(file_path: str | Path, current_hash: str) -> bool:
    """
    Compare the current hash with the stored hash.

    Returns:
        True  -> File content changed.
        False -> File unchanged or first time seen.
    """

    previous_hash = get_previous_hash(file_path)

    if previous_hash is None:
        update_hash(file_path, current_hash)
        return False

    if previous_hash != current_hash:
        update_hash(file_path, current_hash)
        return True

    return False