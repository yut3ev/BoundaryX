import os
from pathlib import Path
import sys

import pytest

from boundaryx.security.secrets import SecretStore


def test_secret_store_round_trip_with_protected_file_fallback(tmp_path: Path, monkeypatch):
    monkeypatch.setitem(sys.modules, "keyring", None)
    store = SecretStore(tmp_path)
    assert store.key_storage == "protected_local_file"
    store.store_secret("gemini", "api_key", "test-secret-value")
    assert store.get_secret("gemini", "api_key") == "test-secret-value"
    assert store.delete_secret("gemini", "api_key") is True
    assert store.get_secret("gemini", "api_key") is None
    if os.name != "nt":
        assert (tmp_path / ".secret_key").stat().st_mode & 0o777 == 0o600


def test_corrupt_vault_is_never_silently_overwritten(tmp_path: Path, monkeypatch):
    monkeypatch.setitem(sys.modules, "keyring", None)
    store = SecretStore(tmp_path)
    store.vault_file.write_bytes(b"corrupt-ciphertext")
    before = store.vault_file.read_bytes()
    with pytest.raises(RuntimeError, match="corrupted"):
        store.store_secret("service", "token", "new-value")
    assert store.vault_file.read_bytes() == before


def test_require_os_keyring_fails_closed_when_unavailable(tmp_path: Path, monkeypatch):
    monkeypatch.setitem(sys.modules, "keyring", None)
    monkeypatch.setenv("BOUNDARYX_REQUIRE_OS_KEYRING", "1")
    with pytest.raises(RuntimeError, match="no working OS keyring"):
        SecretStore(tmp_path)
