"""
SQLite Database Backup & Restore Utility for CyberSentinel AI.

Uses SQLite's built-in online backup API (`sqlite3.Connection.backup`), which
safely copies the live database even while WAL mode is active.

Usage:
    python backup.py                 # Create timestamped backup in backups/
    python backup.py --restore PATH  # Restore database from a backup file
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import BACKUPS_DIR
from backend.database import get_db_path, init_db


def create_backup(
    source_db: Path | None = None,
    backup_dir: Path | None = None,
) -> Path:
    """Create a consistent SQLite backup file using SQLite's online backup API."""
    src_path = source_db or get_db_path()
    if not src_path.exists():
        init_db(src_path)

    dest_dir = backup_dir or BACKUPS_DIR
    dest_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = dest_dir / f"cybersentinel_backup_{timestamp}.db"

    src_conn = sqlite3.connect(str(src_path), timeout=30.0)
    dst_conn = sqlite3.connect(str(backup_path), timeout=30.0)
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()

    return backup_path


def restore_backup(
    backup_file: Path,
    target_db: Path | None = None,
) -> Path:
    """Restore a SQLite backup file safely using SQLite's online backup API."""
    if not backup_file.exists():
        raise FileNotFoundError(f"Backup file not found: {backup_file}")

    dst_path = target_db or get_db_path()
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    src_conn = sqlite3.connect(str(backup_file), timeout=30.0)
    dst_conn = sqlite3.connect(str(dst_path), timeout=30.0)
    try:
        # Verify backup integrity before restoring
        integrity = src_conn.execute("PRAGMA integrity_check;").fetchone()
        if not integrity or integrity[0] != "ok":
            raise ValueError("Backup file failed SQLite integrity_check.")
        src_conn.backup(dst_conn)
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()

    return dst_path


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberSentinel AI SQLite Backup & Restore Tool")
    parser.add_argument(
        "--restore",
        type=str,
        default=None,
        help="Path to a backup .db file to restore into the active database.",
    )
    args = parser.parse_args()

    if args.restore:
        restored = restore_backup(Path(args.restore))
        print(f"Database successfully restored to: {restored}")
    else:
        backup_file = create_backup()
        print(f"Database backup created successfully: {backup_file}")
        print(
            "Privacy note: SQLite backups are unencrypted by default and may retain "
            "records deleted after the backup was created."
        )


if __name__ == "__main__":
    main()
