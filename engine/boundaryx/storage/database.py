from contextlib import contextmanager
import importlib
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any, Generator, Optional

logger = logging.getLogger("boundaryx.storage")


class DatabaseEncryptionError(RuntimeError):
    """Raised when encrypted storage cannot be opened or safely migrated."""


class Database:
    """
    SQLite storage engine for BoundaryX.

    Plain SQLite remains the backwards-compatible default. Encrypted storage is
    opt-in and requires the optional SQLCipher driver plus a key supplied by the
    caller (preferably retrieved from the OS keyring).
    """

    def __init__(self, db_path: Path, encryption_key: Optional[bytes] = None):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._encryption_key = encryption_key
        self._connection: Optional[Any] = None
        self._init_connection()

    @staticmethod
    def _load_sqlcipher():
        try:
            module = importlib.import_module("sqlcipher3.dbapi2")
        except ImportError as exc:
            raise DatabaseEncryptionError(
                "Encrypted storage requires the optional 'sqlcipher3-binary' package. "
                "Install the optional driver with `pip install sqlcipher3-binary`."
            ) from exc
        return module

    @staticmethod
    def _validate_key(key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) < 32:
            raise DatabaseEncryptionError("SQLCipher key must be at least 32 bytes")

    @staticmethod
    def _apply_key(connection: Any, key: bytes) -> None:
        # Hex encoding avoids SQL/PRAGMA injection and never logs the key.
        connection.execute(f"PRAGMA key = \"x'{key.hex()}'\";")
        version = connection.execute("PRAGMA cipher_version;").fetchone()
        if not version or not version[0]:
            raise DatabaseEncryptionError("Loaded SQLite driver does not expose SQLCipher")
        try:
            connection.execute("SELECT count(*) FROM sqlite_master;").fetchone()
        except Exception as exc:
            raise DatabaseEncryptionError(
                "Could not authenticate/decrypt the database. Check the key and database format."
            ) from exc

    def _init_connection(self) -> None:
        if self._encryption_key is None:
            driver = sqlite3
        else:
            self._validate_key(self._encryption_key)
            driver = self._load_sqlcipher()

        self._connection = driver.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None,
        )
        try:
            if self._encryption_key is not None:
                self._apply_key(self._connection, self._encryption_key)
            self._connection.row_factory = driver.Row
            with self._connection:
                self._connection.execute("PRAGMA foreign_keys = ON;")
                self._connection.execute("PRAGMA journal_mode = WAL;")
                self._connection.execute("PRAGMA synchronous = NORMAL;")
        except Exception:
            self._connection.close()
            self._connection = None
            raise

    @property
    def conn(self):
        if self._connection is None:
            self._init_connection()
        return self._connection

    @contextmanager
    def transaction(self) -> Generator[Any, None, None]:
        """Context manager for explicit atomic transactions."""
        cursor = self.conn.cursor()
        cursor.execute("BEGIN IMMEDIATE;")
        try:
            yield cursor
            if self.conn.in_transaction:
                cursor.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                cursor.execute("ROLLBACK;")
            raise
        finally:
            cursor.close()

    def backup(self, destination_path: Path) -> Path:
        """Creates a consistent online snapshot using the SQLite backup API."""
        dest = Path(destination_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if self._encryption_key is None:
            backup_driver = sqlite3
        else:
            backup_driver = self._load_sqlcipher()
        backup_conn = backup_driver.connect(str(dest))
        try:
            if self._encryption_key is not None:
                self._apply_key(backup_conn, self._encryption_key)
            with backup_conn:
                self.conn.backup(backup_conn, pages=100)
            logger.info("Database backup created successfully at %s", dest)
            return dest
        finally:
            backup_conn.close()

    @classmethod
    def encrypt_existing_database(
        cls,
        source_path: Path,
        backup_path: Path,
        encryption_key: bytes,
    ) -> Path:
        """
        Explicitly encrypts a plaintext SQLite database in place.

        The caller must stop all application processes and close all DB handles
        before invoking this operation. A verified plaintext backup is created
        first and retained. The original file is replaced only after SQLCipher
        export and a keyed integrity/read check both succeed.
        """
        source = Path(source_path).resolve()
        backup = Path(backup_path).resolve()
        cls._validate_key(encryption_key)
        if not source.is_file():
            raise DatabaseEncryptionError("Source database does not exist")
        if source == backup or backup.exists():
            raise DatabaseEncryptionError("Backup path must be distinct and must not already exist")
        backup.parent.mkdir(parents=True, exist_ok=True)
        source.parent.mkdir(parents=True, exist_ok=True)

        driver = cls._load_sqlcipher()
        snapshot_fd, snapshot_name = tempfile.mkstemp(prefix=".boundaryx-snapshot-", suffix=".db", dir=source.parent)
        os.close(snapshot_fd)
        encrypted_fd, encrypted_name = tempfile.mkstemp(prefix=".boundaryx-encrypted-", suffix=".db", dir=source.parent)
        os.close(encrypted_fd)
        snapshot = Path(snapshot_name)
        encrypted_tmp = Path(encrypted_name)
        snapshot_conn = sqlite3.connect(str(snapshot))
        source_conn = sqlite3.connect(str(source))
        export_conn = None
        try:
            checkpoint = source_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            if checkpoint and checkpoint[0] != 0:
                raise DatabaseEncryptionError("Could not checkpoint the source WAL; stop all database users and retry")
            with snapshot_conn:
                source_conn.backup(snapshot_conn, pages=100)
            source_conn.close()
            source_conn = None

            # Preserve a verified, readable plaintext recovery copy before replacing anything.
            shutil.copy2(snapshot, backup)
            backup_check = sqlite3.connect(str(backup))
            try:
                integrity = backup_check.execute("PRAGMA integrity_check;").fetchone()
                if not integrity or str(integrity[0]).lower() != "ok":
                    raise DatabaseEncryptionError("Plaintext recovery backup integrity check failed")
                backup_check.execute("SELECT count(*) FROM sqlite_master;").fetchone()
            finally:
                backup_check.close()

            export_conn = driver.connect(str(snapshot))
            # SQLCipher must be explicitly told that the export source is plaintext SQLite.
            export_conn.execute("PRAGMA key = '';")
            export_conn.execute("SELECT count(*) FROM sqlite_master;").fetchone()
            export_conn.execute(
                "ATTACH DATABASE ? AS encrypted KEY ?;",
                (str(encrypted_tmp), f"x'{encryption_key.hex()}'"),
            )
            export_conn.execute("SELECT sqlcipher_export('encrypted');")
            export_conn.execute("DETACH DATABASE encrypted;")
            export_conn.close()
            export_conn = None

            verify = driver.connect(str(encrypted_tmp))
            try:
                cls._apply_key(verify, encryption_key)
                integrity = verify.execute("PRAGMA cipher_integrity_check;").fetchall()
                if integrity and any(str(row[0]).lower() != "ok" for row in integrity):
                    raise DatabaseEncryptionError("Encrypted database integrity check failed")
                verify.execute("SELECT count(*) FROM sqlite_master;").fetchone()
            finally:
                verify.close()

            # Remove old plaintext WAL sidecars before the atomic replacement.
            # The snapshot already includes committed WAL content via SQLite backup.
            for suffix in ("-wal", "-shm"):
                Path(str(source) + suffix).unlink(missing_ok=True)
            os.replace(encrypted_tmp, source)
            logger.warning(
                "Database encrypted in place; plaintext recovery backup retained at %s",
                backup,
            )
            return backup
        except DatabaseEncryptionError:
            raise
        except Exception as exc:
            raise DatabaseEncryptionError(
                "Database encryption failed; the original database was not replaced"
            ) from exc
        finally:
            if source_conn is not None:
                source_conn.close()
            if export_conn is not None:
                export_conn.close()
            snapshot_conn.close()
            for temporary in (snapshot, encrypted_tmp):
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    logger.exception("Could not remove temporary database file %s", temporary)

    def close(self) -> None:
        if self._connection is not None:
            try:
                self._connection.close()
            except Exception:
                pass
            self._connection = None
