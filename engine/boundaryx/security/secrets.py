import json
import logging
import os
from pathlib import Path
import tempfile
import threading
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger("boundaryx.security.secrets")

_KEYRING_SERVICE = "BoundaryX.SecretStore"


class SecretStore:
    """
    Secret storage with OS-keyring-first key management and a compatibility
    fallback for existing installations. Set BOUNDARYX_REQUIRE_OS_KEYRING=1
    to refuse file-key fallback on systems without a working OS keyring.
    """

    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.data_dir, 0o700)
        self.vault_file = self.data_dir / "secrets.enc"
        self.master_key_file = self.data_dir / ".secret_key"
        self._lock = threading.RLock()
        self._cipher: Optional[Fernet] = None
        self.key_storage = "unknown"
        self._init_cipher()

    def _keyring_account(self) -> str:
        # Avoid exposing the local data path in OS credential-manager metadata.
        import hashlib
        return hashlib.sha256(str(self.data_dir).encode("utf-8")).hexdigest()

    def _try_keyring(self, legacy_key: Optional[bytes]) -> Optional[bytes]:
        try:
            import keyring
            from keyring.errors import KeyringError
            from boundaryx.security.keyring_utils import ensure_secure_keyring_backend

            ensure_secure_keyring_backend(keyring)
            account = self._keyring_account()
            stored = keyring.get_password(_KEYRING_SERVICE, account)
            if stored:
                key = stored.encode("ascii")
                if legacy_key is not None and legacy_key != key:
                    raise RuntimeError("OS keyring key conflicts with the legacy local key file")
                self.key_storage = "os_keyring"
                if self.master_key_file.exists():
                    self.master_key_file.unlink()
                return key

            key = legacy_key or Fernet.generate_key()
            keyring.set_password(_KEYRING_SERVICE, account, key.decode("ascii"))
            verified = keyring.get_password(_KEYRING_SERVICE, account)
            if verified != key.decode("ascii"):
                raise KeyringError("OS keyring did not persist the secret key")
            if self.master_key_file.exists():
                self.master_key_file.unlink()
            self.key_storage = "os_keyring"
            return key
        except ImportError:
            return None
        except Exception as exc:
            logger.warning("OS keyring unavailable; retaining protected local-key fallback: %s", exc)
            return None

    def _init_cipher(self) -> None:
        legacy_key = None
        if self.master_key_file.exists():
            legacy_key = self.master_key_file.read_bytes().strip()
            if not legacy_key:
                raise RuntimeError("Legacy SecretStore key file is empty")

        key = self._try_keyring(legacy_key)
        if key is None:
            if os.environ.get("BOUNDARYX_REQUIRE_OS_KEYRING") == "1":
                raise RuntimeError(
                    "BOUNDARYX_REQUIRE_OS_KEYRING is enabled but no working OS keyring is available"
                )
            key = legacy_key or Fernet.generate_key()
            if not self.master_key_file.exists():
                fd = os.open(
                    self.master_key_file,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(fd, "wb") as handle:
                    handle.write(key)
                    handle.flush()
                    os.fsync(handle.fileno())
            if os.name != "nt":
                os.chmod(self.master_key_file, 0o600)
            self.key_storage = "protected_local_file"
        self._cipher = Fernet(key)

    def _load_vault(self) -> dict:
        if not self.vault_file.exists():
            return {}
        try:
            encrypted = self.vault_file.read_bytes()
            if not encrypted:
                return {}
            decrypted = self._cipher.decrypt(encrypted)
            data = json.loads(decrypted.decode("utf-8"))
            if not isinstance(data, dict):
                raise RuntimeError("Secrets vault payload must be a JSON object")
            return data
        except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
            # Never return an empty vault on corruption: a subsequent write could
            # otherwise overwrite the only recoverable copy of encrypted secrets.
            raise RuntimeError("Secrets vault is corrupted or cannot be decrypted") from exc

    def _save_vault(self, data: dict) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        payload = self._cipher.encrypt(json.dumps(data).encode("utf-8"))
        fd, temp_name = tempfile.mkstemp(prefix=".secrets-", suffix=".tmp", dir=self.data_dir)
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                if os.name != "nt":
                    os.chmod(temp_path, 0o600)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.vault_file)
            if os.name != "nt":
                os.chmod(self.vault_file, 0o600)
        except Exception:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def store_secret(self, service: str, key_name: str, secret_value: str) -> None:
        if not service or not key_name or not isinstance(secret_value, str):
            raise ValueError("service, key_name and secret_value are required")
        vault_key = f"{service}:{key_name}"
        with self._lock:
            data = self._load_vault()
            data[vault_key] = secret_value
            self._save_vault(data)

    def get_secret(self, service: str, key_name: str) -> Optional[str]:
        env_var_name = f"{service.upper()}_{key_name.upper()}"
        if env_var_name in os.environ:
            return os.environ[env_var_name]
        if service.lower() == "gemini" and "GEMINI_API_KEY" in os.environ:
            return os.environ["GEMINI_API_KEY"]
        with self._lock:
            return self._load_vault().get(f"{service}:{key_name}")

    def delete_secret(self, service: str, key_name: str) -> bool:
        vault_key = f"{service}:{key_name}"
        with self._lock:
            data = self._load_vault()
            if vault_key not in data:
                return False
            del data[vault_key]
            self._save_vault(data)
            return True
