"""
monitor.py

Real-time file monitoring using Watchdog.
"""

import time
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import analyzer
from config import IGNORE_FILES


class FileMonitorHandler(FileSystemEventHandler):
    """
    Handles filesystem events.
    """

    def should_ignore(self, file_path: str | Path) -> bool:

        file_path = Path(file_path)

        if file_path.is_dir():
            return True

        for item in IGNORE_FILES:
            if item.lower() in str(file_path).lower():
                return True

        return False

    def process_event(self, file_path: str | Path, event_type: str) -> None:

        if self.should_ignore(file_path):
            return

        file_path = Path(file_path)

        if event_type != "Deleted" and not file_path.exists():
            return

        print(f"[{event_type}] {file_path}")

        if event_type != "Deleted":
            analyzer.analyze(str(file_path), event_type)

    def on_created(self, event):

        self.process_event(event.src_path, "Created")

    def on_modified(self, event):

        self.process_event(event.src_path, "Modified")

    def on_deleted(self, event):

        self.process_event(event.src_path, "Deleted")

    def on_moved(self, event):

        self.process_event(event.dest_path, "Moved")


def start_monitoring(watch_folders) -> None:
    """
    Start monitoring the configured folder.
    """

    observer = Observer()

    handler = FileMonitorHandler()

    for folder in watch_folders:
        observer.schedule(
            handler,
            str(folder),
            recursive=True
        )

    observer.start()

    print("=" * 60)
    print(" Secure File Monitoring Tool (SFMT)")
    print("=" * 60)
    print("⟴ Watching Folder : \n")
    for folder in watch_folders:
        print(folder)
    print("Press Ctrl + C to stop monitoring.\n")

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        observer.stop()

        print("\nMonitoring stopped.")

    observer.join()