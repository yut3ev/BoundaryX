import importlib.util
import os
import sys
from pathlib import Path

import pytest

from boundaryx.storage.database import Database, DatabaseEncryptionError


def test_plain_sqlite_remains_backward_compatible(tmp_path: Path):
    db = Database(tmp_path / "plain.db")
    try:
        db.conn.execute("CREATE TABLE sample (value TEXT)")
        db.conn.execute("INSERT INTO sample VALUES ('preserved')")
        assert db.conn.execute("SELECT value FROM sample").fetchone()[0] == "preserved"
    finally:
        db.close()


def test_encrypted_storage_rejects_short_key(tmp_path: Path):
    with pytest.raises(DatabaseEncryptionError, match="at least 32 bytes"):
        Database(tmp_path / "encrypted.db", encryption_key=b"short")


def test_encrypted_storage_requires_optional_sqlcipher_driver(tmp_path: Path):
    if importlib.util.find_spec("sqlcipher3") is not None:
        pytest.skip("SQLCipher driver is installed; integration behavior is covered separately")
    with pytest.raises(DatabaseEncryptionError, match="sqlcipher3-binary"):
        Database(tmp_path / "encrypted.db", encryption_key=b"x" * 32)


@pytest.mark.skipif(
    importlib.util.find_spec("sqlcipher3") is None,
    reason="Optional SQLCipher integration dependency is not installed",
)
def test_plain_database_conversion_preserves_data_and_backup(tmp_path: Path):
    source = tmp_path / "boundaryx.db"
    backup = tmp_path / "boundaryx-pre-encryption.db"
    plain = Database(source)
    plain.conn.execute("CREATE TABLE sample (value TEXT)")
    plain.conn.execute("INSERT INTO sample VALUES ('preserved')")
    plain.close()

    Database.encrypt_existing_database(source, backup, b"k" * 32)

    assert backup.exists()
    backup_db = Database(backup)
    try:
        assert backup_db.conn.execute("SELECT value FROM sample").fetchone()[0] == "preserved"
    finally:
        backup_db.close()

    encrypted = Database(source, encryption_key=b"k" * 32)
    encrypted_backup_path = tmp_path / "encrypted-backup.db"
    try:
        assert encrypted.conn.execute("SELECT value FROM sample").fetchone()[0] == "preserved"
        encrypted.backup(encrypted_backup_path)
    finally:
        encrypted.close()

    encrypted_backup = Database(encrypted_backup_path, encryption_key=b"k" * 32)
    try:
        assert encrypted_backup.conn.execute("SELECT value FROM sample").fetchone()[0] == "preserved"
    finally:
        encrypted_backup.close()

    with pytest.raises(DatabaseEncryptionError):
        Database(source, encryption_key=b"z" * 32)


def test_database_key_is_created_and_reused_in_os_keyring(tmp_path: Path, monkeypatch):
    class FakeKeyring:
        values = {}

        @classmethod
        def get_password(cls, service, account):
            return cls.values.get((service, account))

        @classmethod
        def set_password(cls, service, account, value):
            cls.values[(service, account)] = value

        @staticmethod
        def get_keyring():
            return object()

    monkeypatch.setitem(sys.modules, "keyring", FakeKeyring)
    db_path = tmp_path / "keyring.db"
    first = Database.load_or_create_keyring_key(db_path)
    second = Database.load_or_create_keyring_key(db_path)
    assert len(first) == 32
    assert second == first


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits are not portable to Windows")
def test_database_and_backup_files_are_owner_only(tmp_path: Path):
    db_path = tmp_path / "private.db"
    db = Database(db_path)
    try:
        assert db_path.stat().st_mode & 0o777 == 0o600
        backup_path = tmp_path / "private-backup.db"
        db.backup(backup_path)
        assert backup_path.stat().st_mode & 0o777 == 0o600
    finally:
        db.close()


def test_database_backup_refuses_to_overwrite_existing_file(tmp_path: Path):
    db = Database(tmp_path / "source.db")
    destination = tmp_path / "existing-backup.db"
    destination.write_bytes(b"preserve-this")
    try:
        with pytest.raises(FileExistsError, match="Refusing to overwrite"):
            db.backup(destination)
    finally:
        db.close()
    assert destination.read_bytes() == b"preserve-this"
