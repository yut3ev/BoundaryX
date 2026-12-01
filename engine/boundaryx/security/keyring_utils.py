"""Validation helpers for selecting a system-backed keyring provider."""

from __future__ import annotations


def ensure_secure_keyring_backend(keyring_module) -> None:
    """Reject known fail, null, and plaintext file backends."""
    try:
        backend = keyring_module.get_keyring()
    except Exception as exc:
        raise RuntimeError("Unable to inspect the configured OS keyring backend") from exc

    identity = f"{backend.__class__.__module__}.{backend.__class__.__name__}".lower()
    unsafe_markers = (
        "keyring.backends.fail",
        "keyring.backends.null",
        "plaintext",
        "keyrings.alt.file",
        "keyring.backends.chainer",
    )
    if any(marker in identity for marker in unsafe_markers):
        raise RuntimeError(
            f"Refusing insecure keyring backend '{identity}'; configure Windows Credential Manager, "
            "macOS Keychain, SecretService, or KWallet."
        )
