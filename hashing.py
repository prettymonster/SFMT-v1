"""
hashing.py

Generates SHA-256 hash for files.
"""

import hashlib
from pathlib import Path

CHUNK_SIZE = 65536  # 64 KB


def generate_hash(file_path: str | Path) -> str | None:
    """
    Generate SHA-256 hash of a file.

    Args:
        file_path: Path to the file.

    Returns:
        SHA-256 hexadecimal hash string if successful,
        otherwise None.
    """

    file_path = Path(file_path)

    if not file_path.exists() or not file_path.is_file():
        return None

    sha256 = hashlib.sha256()

    try:
        with file_path.open("rb") as file:
            while True:
                chunk = file.read(CHUNK_SIZE)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    except (PermissionError, OSError):
        return None