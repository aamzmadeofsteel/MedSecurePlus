from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import key_manager


def sha256_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_for_recipient(plaintext: bytes, recipient_public_pem: bytes) -> dict:
    """Envelope encryption: AES-256-GCM + RSA-OAEP wrapped session key."""
    session_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, None)
    public_key = serialization.load_pem_public_key(recipient_public_pem)
    wrapped_key = public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "ciphertext": ciphertext,
        "nonce": nonce,
        "wrapped_key": wrapped_key,
    }


def decrypt_for_recipient(ciphertext: bytes, nonce: bytes, wrapped_key: bytes, recipient_user_id: int) -> bytes:
    private_key = key_manager.load_private_key(recipient_user_id)
    session_key = private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return AESGCM(session_key).decrypt(nonce, ciphertext, None)


def sign_hash(file_hash_hex: str, sender_user_id: int) -> bytes:
    private_key = key_manager.load_private_key(sender_user_id)
    return private_key.sign(
        bytes.fromhex(file_hash_hex),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def verify_signature(file_hash_hex: str, signature: bytes, sender_public_pem: bytes) -> bool:
    public_key = serialization.load_pem_public_key(sender_public_pem)
    try:
        public_key.verify(
            signature,
            bytes.fromhex(file_hash_hex),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def verify_integrity(data: bytes, expected_hash: str) -> bool:
    return sha256_hash(data) == expected_hash


def encrypt_insecure_passthrough(plaintext: bytes) -> dict:
    """Comparison mode for classroom Wireshark labs only."""
    return {"ciphertext": plaintext, "nonce": None, "wrapped_key": None}
