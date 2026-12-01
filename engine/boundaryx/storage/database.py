from contextlib import contextmanager
import hashlib
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
from datetime import datetime, timezone
from typing import Any, Generator, Optional

logger = logging.getLogger("boundaryx.storage")


class DatabaseEncryptionError(RuntimeError):
    """Raised when encrypted database setup, access, or migration fails."""


def _load_sqlcipher():
    """Load the optional SQLCipher DB-API driver without weakening plain SQLite mode."""
    try:
        from sqlcipher3 import dbapi2 as sqlcipher
    except ImportError as exc:
        raise DatabaseEncryptionError(
            "Encrypted database support requires the optional 'encrypted-storage' extra "
            "(sqlcipher3-binary). Install it before opening an encrypted database."
        ) from exc
    return sqlcipher


def _apply_sqlcipher_key(connection: Any, key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise DatabaseEncryptionError("SQLCipher database keys must be exactly 32 bytes (at least 32 bytes required)")
    # Hex encoding avoids SQL/PRAGMA injection and preserves arbitrary key bytes.
    connection.execute(f'PRAGMA key = "x\'{key.hex()}\'"')
    version = connection.execute("PRAGMA cipher_version;").fetchone()
    if not version or not version[0]:
        raise RuntimeError("The loaded SQLite driver does not provide SQLCipher")


class Database:
    """
    SQLite storage engine. Plain SQLite remains the backwards-compatible default.
    Pass a 32-byte key to opt into SQLCipher; encrypted databases never silently
    fall back to plaintext SQLite.
    """

    def __init__(self, db_path: Path, encryption_key: Optional[bytes] = None):
        self.db_path = Path(db_path).expanduser()
        parent_existed = self.db_path.parent.exists()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt" and not parent_existed:
            os.chmod(self.db_path.parent, 0o700)
        if encryption_key is not None and (
            not isinstance(encryption_key, bytes) or len(encryption_key) != 32
        ):
            raise DatabaseEncryptionError("SQLCipher database keys must be at least 32 bytes")
        self._encryption_key = encryption_key
        self._driver = _load_sqlcipher() if encryption_key is not None else sqlite3
        self._connection: Optional[Any] = None
        self._init_connection()

    def _init_connection(self) -> None:
        connection = self._driver.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None,
        )
        try:
            if os.name != "nt" and self.db_path.exists():
                os.chmod(self.db_path, 0o600)
            connection.row_factory = self._driver.Row
            if self._encryption_key is not None:
                _apply_sqlcipher_key(connection, self._encryption_key)
                # Force a read now so a wrong key or plaintext file fails at startup.
                connection.execute("SELECT count(*) FROM sqlite_master;").fetchone()
            with connection:
                connection.execute("PRAGMA foreign_keys = ON;")
                connection.execute("PRAGMA journal_mode = WAL;")
                connection.execute("PRAGMA synchronous = NORMAL;")
        except Exception as exc:
            connection.close()
            if self._encryption_key is not None and not isinstance(exc, DatabaseEncryptionError):
                raise DatabaseEncryptionError(
                    "Unable to open encrypted database: wrong key or invalid encrypted database"
                ) from exc
            raise
        self._connection = connection

    @property
    def is_encrypted(self) -> bool:
        return self._encryption_key is not None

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
        """Create a consistent backup using the same encryption mode as the source."""
        dest = Path(destination_path)
        if dest.resolve() == self.db_path.resolve():
            raise ValueError("Backup destination must differ from the source database")
        if dest.exists():
            raise FileExistsError(f"Refusing to overwrite existing database backup: {dest}")
        parent_existed = dest.parent.exists()
        dest.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt" and not parent_existed:
            os.chmod(dest.parent, 0o700)
        backup_conn = self._driver.connect(str(dest))
        try:
            if os.name != "nt":
                os.chmod(dest, 0o600)
            if self._encryption_key is not None:
                _apply_sqlcipher_key(backup_conn, self._encryption_key)
            with backup_conn:
                self.conn.backup(backup_conn, pages=100)
            integrity = backup_conn.execute("PRAGMA integrity_check;").fetchone()
            if not integrity or integrity[0] != "ok":
                raise DatabaseEncryptionError("Database backup integrity check failed")
            logger.info(
                "Database backup created successfully (encrypted=%s)",
                self.is_encrypted,
            )
            return dest
        finally:
            backup_conn.close()

    def migrate_to_encrypted(self, destination_path: Path, encryption_key: bytes) -> Path:
        """
        Copy a plaintext database into a new SQLCipher file. The source is never
        modified or deleted. The caller must verify the new file and switch paths
        explicitly after making an independent backup.
        """
        if self.is_encrypted:
            raise DatabaseEncryptionError("Source database is already encrypted")
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise DatabaseEncryptionError("SQLCipher database keys must be exactly 32 bytes (at least 32 bytes required)")
        dest = Path(destination_path)
        if dest.resolve() == self.db_path.resolve():
            raise DatabaseEncryptionError("Encrypted destination must differ from the source database")
        if dest.exists():
            raise FileExistsError(f"Refusing to overwrite existing destination: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        cipher = _load_sqlcipher()
        # Open the source through SQLCipher's compatibility layer, then export
        # into an attached encrypted destination. This avoids cross-driver
        # sqlite3.Connection.backup() type incompatibilities.
        source_conn = cipher.connect(str(self.db_path))
        try:
            if source_conn.execute("PRAGMA cipher_version;").fetchone()[0] is None:
                raise DatabaseEncryptionError("SQLCipher is required for encrypted migration")
            source_conn.execute(
                f'ATTACH DATABASE ? AS encrypted KEY "x\'{encryption_key.hex()}\'"',
                (str(dest),),
            )
            source_conn.execute("SELECT sqlcipher_export('encrypted');")
            source_conn.execute("DETACH DATABASE encrypted;")
            source_conn.close()
            if os.name != "nt":
                os.chmod(dest, 0o600)
            verify_conn = cipher.connect(str(dest))
            try:
                _apply_sqlcipher_key(verify_conn, encryption_key)
                check = verify_conn.execute("PRAGMA integrity_check;").fetchone()
                if not check or check[0] != "ok":
                    raise DatabaseEncryptionError("SQLCipher migration integrity check failed")
                verify_conn.execute("PRAGMA journal_mode = DELETE;")
            finally:
                verify_conn.close()
        except Exception:
            try:
                source_conn.close()
            except Exception:
                pass
            # Delete only the new, incomplete destination created by this method.
            for suffix in ("", "-wal", "-shm"):
                candidate = Path(str(dest) + suffix)
                if candidate.exists():
                    candidate.unlink()
            raise
        return dest

    @staticmethod
    def encrypt_existing_database(
        source_path: Path,
        plaintext_backup_path: Path,
        encryption_key: bytes,
    ) -> Path:
        """
        Explicitly encrypt a database in place only after creating a separate,
        readable plaintext backup and verifying a temporary encrypted copy.
        The application must be stopped before calling this method.
        """
        source = Path(source_path)
        backup = Path(plaintext_backup_path)
        if source.resolve() == backup.resolve():
            raise DatabaseEncryptionError("Backup path must differ from source database")
        if backup.exists():
            raise FileExistsError(f"Refusing to overwrite existing backup: {backup}")
        if not source.exists():
            raise FileNotFoundError(source)

        db = Database(source)
        temp_path = None
        try:
            db.backup(backup)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{source.name}.encrypted-",
                suffix=".db",
                dir=str(source.parent),
            )
            os.close(fd)
            Path(temp_name).unlink()
            temp_path = Path(temp_name)
            db.migrate_to_encrypted(temp_path, encryption_key)
        except Exception:
            if backup.exists():
                logger.warning("Plaintext pre-encryption backup retained at %s", backup)
            raise
        finally:
            try:
                db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            db.close()

        # Remove only stale sidecars for the checkpointed source before the
        # atomic swap; otherwise an old plaintext WAL could be replayed.
        try:
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(source) + suffix)
                if sidecar.exists():
                    sidecar.unlink()
            os.replace(temp_path, source)
        except Exception:
            if temp_path and temp_path.exists():
                temp_path.unlink()
            raise
        return source

    @staticmethod
    def load_or_create_keyring_key(db_path: Path) -> bytes:
        """Load or securely provision a per-database key in the OS credential manager."""
        try:
            import keyring
            from boundaryx.security.keyring_utils import ensure_secure_keyring_backend
            ensure_secure_keyring_backend(keyring)
        except ImportError as exc:
            raise DatabaseEncryptionError(
                "OS keyring support requires the optional 'os-keyring' extra"
            ) from exc
        account = hashlib.sha256(
            str(Path(db_path).expanduser().resolve()).encode("utf-8")
        ).hexdigest()
        service = "BoundaryX.Database"
        stored = keyring.get_password(service, account)
        if stored:
            try:
                key = bytes.fromhex(stored)
            except ValueError as exc:
                raise DatabaseEncryptionError("Stored database key is malformed") from exc
            if len(key) != 32:
                raise DatabaseEncryptionError("Stored database key has an invalid length")
            return key

        key = secrets.token_bytes(32)
        keyring.set_password(service, account, key.hex())
        if keyring.get_password(service, account) != key.hex():
            raise DatabaseEncryptionError("OS keyring did not persist the database key")
        return key

    @classmethod
    def open_encrypted_with_keyring(cls, db_path: Path) -> "Database":
        """
        Open a SQLCipher database using a per-path OS-keyring key. A legacy
        plaintext SQLite database is converted offline with a unique backup;
        an existing non-SQLite-header file is treated as encrypted and must
        decrypt with the existing key or startup fails without rewriting it.
        """
        _load_sqlcipher()
        path = Path(db_path).expanduser().resolve()
        key = cls.load_or_create_keyring_key(path)
        if path.exists() and path.stat().st_size > 0:
            with path.open("rb") as handle:
                header = handle.read(16)
            if header == b"SQLite format 3\x00":
                backup_dir = path.parent / "backups"
                backup_dir.mkdir(parents=True, exist_ok=True)
                timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                backup_path = backup_dir / f"pre_sqlcipher_{timestamp}.db"
                if backup_path.exists():
                    backup_path = backup_dir / f"pre_sqlcipher_{timestamp}_{secrets.token_hex(4)}.db"
                cls.encrypt_existing_database(path, backup_path, key)
        return cls(path, encryption_key=key)

    @staticmethod
    def generate_encryption_key() -> bytes:
        """Generate a cryptographically random 256-bit SQLCipher key."""
        return secrets.token_bytes(32)

    def close(self) -> None:
        if self._connection is not None:
            try:
                self._connection.close()
            except Exception:
                pass
            self._connection = None
