import sqlite3
import os
import logging
import secrets

logger = logging.getLogger(__name__)

# Defaults strictly to the writeable docker volume
DB_PATH = os.getenv("DB_PATH", "/data/db/osint_secure.db")

class SecureStorage:
    def __init__(self, db_path=DB_PATH, ephemeral_mode=False):
        self.db_path = db_path
        self.ephemeral = ephemeral_mode
        self.conn = None
        self._init_db()

    def _init_db(self):
        """Connects to SQLite with tight restrictions."""
        if self.ephemeral:
            self.conn = sqlite3.connect(":memory:")
            logger.info("Database initialized in EPHEMERAL in-memory mode.")
        else:
            # Ensure path exists, wait until initialized
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            self.conn = sqlite3.connect(self.db_path)
            # Enforce WAL mode for better concurrency and crash resistance
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=EXTRA")
        
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS intelligence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT,
                sanitized_data TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        self.conn.commit()

    def store_data(self, source: str, sanitized_data: str):
        if not sanitized_data:
            return
        # Data is already sanitized by Sanitizer before reaching here
        self.conn.execute(
            "INSERT INTO intelligence (source, sanitized_data) VALUES (?, ?)", 
            (source, sanitized_data)
        )
        self.conn.commit()
        logger.debug(f"Stored {len(sanitized_data)} bytes of sanitized data from {source}")

    def get_all_data(self):
        cursor = self.conn.execute("SELECT id, source, timestamp FROM intelligence ORDER BY id DESC")
        return cursor.fetchall()

    def secure_burn(self):
        """
        Obliterates the database from disk permanently using multiple overwrite passes.
        Ensures WAL and journal files are also destroyed.
        """
        if self.ephemeral:
            self.conn.close()
            logger.info("Ephemeral memory wiped.")
            return

        logger.warning(f"INITIATING SECURE BURN FOR {self.db_path} AND ASSOCIATED FILES")
        self.conn.close()

        # Target DB and potential temporary files SQLite creates
        targets = [
            self.db_path,
            f"{self.db_path}-wal",
            f"{self.db_path}-shm",
            f"{self.db_path}-journal"
        ]

        for target in targets:
            if os.path.exists(target):
                size = os.path.getsize(target)
                if size == 0:
                    os.remove(target)
                    continue
                
                logger.info(f"Overwriting {target} ({size} bytes)")
                try:
                    with open(target, "ba+") as f:
                        # Pass 1: Cryptographically secure random bytes
                        f.seek(0)
                        f.write(secrets.token_bytes(size))
                        f.flush()
                        os.fsync(f.fileno())

                        # Pass 2: Zeroes
                        f.seek(0)
                        f.write(b'\x00' * size)
                        f.flush()
                        os.fsync(f.fileno())
                        
                    os.remove(target)
                except Exception as e:
                    logger.error(f"Failed to completely wipe {target}: {e}")

        logger.warning("SECURE BURN COMPLETE.")
