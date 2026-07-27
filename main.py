"""
main.py

Entry point for the Secure File Monitoring Tool (SFMT).
"""

from pathlib import Path

from monitor import start_monitoring


def get_watch_folders():
    """
    Take one or more folders from the user.
    """

    folders = []

    print("=" * 60)
    print("Enter folders to monitor")
    print("=" * 60)

    while True:

        folder = input("Folder Path: ").strip()

        path = Path(folder)

        if not path.exists():
            print("Folder does not exist.\n")
            continue

        if not path.is_dir():
            print("Please enter a folder path.\n")
            continue

        folders.append(path.resolve())

        choice = input(
            "\nMonitor another folder? (y/n): "
        ).strip().lower()

        if choice != "y":
            break

    return folders


def main():

    folders = get_watch_folders()

    start_monitoring(folders)


if __name__ == "__main__":
    main()