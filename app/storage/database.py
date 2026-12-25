"""SQLite persistence layer with structured metadata storage and multi-pass secure burn."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any

from app.pipeline.sanitizer import Sanitizer

logger = logging.getLogger(__name__)


def resolve_default_db_path() -> str:
    """Resolve a cross-platform default database path (Docker volume or local ./data/db)."""
    env_path = os.getenv("OSINT_DB_PATH") or os.getenv("DB_PATH")
    if env_path:
        return env_path
    docker_dir = Path("/data/db")
    if docker_dir.exists() and docker_dir.is_dir():
        return str(docker_dir / "osint_secure.db")
    return str(Path.cwd() / "data" / "db" / "osint_secure.db")


DB_PATH = resolve_default_db_path()


class SecureStorage:
    """SQLite-backed intelligence history store with WAL durability and secure-burn wiping."""

    def __init__(self, db_path: str | Path | None = None, ephemeral_mode: bool = False):
        self.db_path = str(db_path) if db_path is not None else resolve_default_db_path()
        self.ephemeral = ephemeral_mode
        self._lock = threading.RLock()
        self.conn: sqlite3.Connection | None = None
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            if self.ephemeral:
                self.conn = sqlite3.connect(":memory:", check_same_thread=False)
                logger.info("Database initialized in EPHEMERAL in-memory mode.")
            else:
                parent = os.path.dirname(os.path.abspath(self.db_path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
                self.conn.execute("PRAGMA journal_mode=WAL")
                self.conn.execute("PRAGMA synchronous=EXTRA")

            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intelligence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    scan_type TEXT DEFAULT 'scrape',
                    sanitized_data TEXT NOT NULL,
                    metadata_json TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            # Migrate older schemas that lacked scan_type / metadata_json
            existing_cols = {
                row[1] for row in self.conn.execute("PRAGMA table_info(intelligence)").fetchall()
            }
            if "scan_type" not in existing_cols:
                self.conn.execute("ALTER TABLE intelligence ADD COLUMN scan_type TEXT DEFAULT 'scrape'")
            if "metadata_json" not in existing_cols:
                self.conn.execute("ALTER TABLE intelligence ADD COLUMN metadata_json TEXT")
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
            if self.conn is not None:
                self.conn.close()
                self.conn = None

    def store_data(
        self,
        source: str,
        sanitized_data: str,
        *,
        scan_type: str = "scrape",
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Persist sanitized intelligence text and optional structured metadata."""
        clean_source = Sanitizer.sanitize(source)
        clean_data = Sanitizer.sanitize(sanitized_data)
        if not clean_data and not metadata:
            return -1

        meta_json = json.dumps(metadata, ensure_ascii=False) if metadata is not None else None
        with self._lock:
            if self.conn is None:
                raise RuntimeError("Database connection is closed.")
            cursor = self.conn.execute(
                """
                INSERT INTO intelligence (source, scan_type, sanitized_data, metadata_json)
                VALUES (?, ?, ?, ?)
                """,
                (clean_source, Sanitizer.sanitize(scan_type), clean_data, meta_json),
            )
            self.conn.commit()
            row_id = int(cursor.lastrowid or 0)
        logger.debug("Stored record #%d (%s) for %s", row_id, scan_type, clean_source)
        return row_id

    def get_all_data(self, limit: int = 100) -> list[tuple[int, str, str]]:
        """Return (id, source, timestamp) tuples ordered newest-first."""
        with self._lock:
            if self.conn is None:
                return []
            cursor = self.conn.execute(
                "SELECT id, source, timestamp FROM intelligence ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            return cursor.fetchall()

    def list_records(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return structured summary rows for stored scans."""
        with self._lock:
            if self.conn is None:
                return []
            rows = self.conn.execute(
                """
                SELECT id, source, scan_type, timestamp, substr(sanitized_data, 1, 160)
                FROM intelligence
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": row[0],
                "source": row[1],
                "scan_type": row[2] or "scrape",
                "timestamp": row[3],
                "preview": row[4] or "",
            }
            for row in rows
        ]

    def get_record(self, record_id: int) -> dict[str, Any] | None:
        """Fetch a full stored record by ID, decoding its metadata JSON if present."""
        with self._lock:
            if self.conn is None:
                return None
            row = self.conn.execute(
                """
                SELECT id, source, scan_type, sanitized_data, metadata_json, timestamp
                FROM intelligence
                WHERE id = ?
                """,
                (record_id,),
            ).fetchone()
        if not row:
            return None
        metadata = None
        if row[4]:
            try:
                metadata = json.loads(row[4])
            except json.JSONDecodeError:
                metadata = None
        return {
            "id": row[0],
            "source": row[1],
            "scan_type": row[2] or "scrape",
            "sanitized_data": row[3],
            "metadata": metadata,
            "timestamp": row[5],
        }

    def secure_burn(self) -> None:
        """
        Obliterate the database from disk using multi-pass overwriting (random + zeroes).
        Ensures WAL, SHM, and journal files are also destroyed.
        """
        if self.ephemeral:
            self.close()
            logger.info("Ephemeral memory wiped.")
            return

        logger.warning("INITIATING SECURE BURN FOR %s AND ASSOCIATED FILES", self.db_path)
        self.close()

        targets = [
            self.db_path,
            f"{self.db_path}-wal",
            f"{self.db_path}-shm",
            f"{self.db_path}-journal",
        ]

        failures: list[str] = []
        for target in targets:
            if not os.path.exists(target):
                continue
            size = os.path.getsize(target)
            if size == 0:
                try:
                    os.remove(target)
                except Exception as exc:
                    logger.error("Failed to remove empty file %s: %s", target, exc)
                    failures.append(f"{target} ({exc})")
                continue

            logger.info("Overwriting %s (%d bytes)", target, size)
            try:
                with open(target, "r+b") as f:
                    f.seek(0)
                    f.write(secrets.token_bytes(size))
                    f.flush()
                    os.fsync(f.fileno())

                    f.seek(0)
                    f.write(b"\x00" * size)
                    f.flush()
                    os.fsync(f.fileno())

                os.remove(target)
            except Exception as exc:
                logger.error("Failed to completely wipe %s: %s", target, exc)
                failures.append(f"{target} ({exc})")

        if failures or any(os.path.exists(t) for t in targets):
            remaining = [t for t in targets if os.path.exists(t)]
            raise RuntimeError(
                f"Secure burn incomplete; locked or remaining files: {remaining or failures}"
            )

        logger.warning("SECURE BURN COMPLETE.")
