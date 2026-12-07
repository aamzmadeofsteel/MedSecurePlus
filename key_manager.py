"""File-backed cryptographic key store.

Replaces the original hardcoded AES demo key with:
- a server master key used only for local wrapping of private keys
- per-user RSA-2048 key pairs generated at registration
- an HMAC key used to protect the audit-log hash chain
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import config


def ensure_dirs() -> None:
    config.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    (config.KEYS_DIR / "users").mkdir(parents=True, exist_ok=True)
    config.CERTS_DIR.mkdir(parents=True, exist_ok=True)
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    config.RECEIVED_DIR.mkdir(parents=True, exist_ok=True)


def _write_secret(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_or_create_master_key() -> bytes:
    ensure_dirs()
    if config.MASTER_KEY_PATH.exists():
        return config.MASTER_KEY_PATH.read_bytes()
    key = os.urandom(32)
    _write_secret(config.MASTER_KEY_PATH, key)
    return key


def load_or_create_audit_key() -> bytes:
    ensure_dirs()
    if config.AUDIT_KEY_PATH.exists():
        return config.AUDIT_KEY_PATH.read_bytes()
    key = os.urandom(32)
    _write_secret(config.AUDIT_KEY_PATH, key)
    return key


def derive_wrapping_key(purpose: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"medsecureplus-v1",
        info=purpose.encode(),
    ).derive(load_or_create_master_key())


def _user_paths(user_id: int) -> tuple[Path, Path]:
    folder = config.KEYS_DIR / "users"
    return folder / f"{user_id}_pub.pem", folder / f"{user_id}_priv.bin"


def generate_user_keypair(user_id: int) -> str:
    """Create an RSA key pair and return the PEM-encoded public key."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    wrap_key = derive_wrapping_key("private-key-wrap")
    nonce = os.urandom(12)
    wrapped = AESGCM(wrap_key).encrypt(nonce, private_pem, None)
    pub_path, priv_path = _user_paths(user_id)
    pub_path.write_bytes(public_pem)
    _write_secret(priv_path, nonce + wrapped)
    return public_pem.decode()


def load_public_key_pem(user_id: int) -> bytes:
    pub_path, _ = _user_paths(user_id)
    return pub_path.read_bytes()


def load_private_key(user_id: int):
    _, priv_path = _user_paths(user_id)
    blob = priv_path.read_bytes()
    nonce, wrapped = blob[:12], blob[12:]
    wrap_key = derive_wrapping_key("private-key-wrap")
    private_pem = AESGCM(wrap_key).decrypt(nonce, wrapped, None)
    return serialization.load_pem_private_key(private_pem, password=None)


def fingerprint(public_pem: bytes | str) -> str:
    from hashlib import sha256

    data = public_pem.encode() if isinstance(public_pem, str) else public_pem
    return sha256(data).hexdigest()[:16]
