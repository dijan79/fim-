"""
realtime_monitor.py
--------------------
Real-time filesystem watcher built on `watchdog`. For every monitored
event it:

    * computes the new SHA-256 hash of the affected file
    * compares it against the signed baseline stored in the database
    * raises a structured ALERT if the file was changed/deleted without
      being re-baselined (i.e. a potential integrity violation)
    * logs every event (INFO / WARNING / ALERT) through LogManager

Author: Dijan Ghale
"""

import os
from datetime import datetime

from watchdog.events import FileSystemEventHandler

from log_manager import LEVEL_INFO, LEVEL_WARNING, LEVEL_ALERT


class FIMEventHandler(FileSystemEventHandler):
    """Watchdog handler that performs live integrity verification."""

    def __init__(self, db_manager, signer, log_manager, active_user=None):
        super().__init__()
        self.db = db_manager
        self.signer = signer
        self.logger = log_manager
        self.active_user = active_user  # username whose key is used for re-baselining

    # ------------------------------------------------------------------
    def on_created(self, event):
        if event.is_directory:
            return
        path = event.src_path
        self.logger.log_event(
            LEVEL_INFO, "FILE_CREATED", filepath=path,
            username=self.active_user or "",
            message="A new file was created in the monitored folder."
        )

    def on_modified(self, event):
        if event.is_directory:
            return
        path = event.src_path
        record = self.db.get_file(path)

        if record is None:
            # File is not part of the integrity baseline - informational only
            self.logger.log_event(
                LEVEL_INFO, "FILE_MODIFIED_UNTRACKED", filepath=path,
                username=self.active_user or "",
                message="An unmonitored file was modified."
            )
            return

        _, username, _file_hash, signature, *_ = record
        try:
            valid = self.signer.verify_signature(username, path, signature)
        except FileNotFoundError:
            valid = False

        if valid:
            self.db.update_status(path, "OK")
            self.logger.log_event(
                LEVEL_INFO, "FILE_MODIFIED_VERIFIED", filepath=path, username=username,
                message="File changed but signature/hash still matches baseline."
            )
        else:
            self.db.update_status(path, "TAMPERED")
            self.logger.log_event(
                LEVEL_ALERT, "INTEGRITY_VIOLATION", filepath=path, username=username,
                message="File content no longer matches the signed baseline! "
                        "Possible unauthorized modification."
            )

    def on_deleted(self, event):
        if event.is_directory:
            return
        path = event.src_path
        record = self.db.get_file(path)

        if record is None:
            self.logger.log_event(
                LEVEL_INFO, "FILE_DELETED_UNTRACKED", filepath=path,
                username=self.active_user or "",
                message="An unmonitored file was deleted."
            )
            return

        _, username, *_ = record
        self.db.update_status(path, "MISSING")
        self.logger.log_event(
            LEVEL_ALERT, "FILE_MISSING", filepath=path, username=username,
            message="A monitored file was deleted!"
        )

    def on_moved(self, event):
        if event.is_directory:
            return
        self.logger.log_event(
            LEVEL_WARNING, "FILE_MOVED", filepath=event.dest_path,
            username=self.active_user or "",
            message=f"File moved/renamed from {event.src_path} to {event.dest_path}."
        )
