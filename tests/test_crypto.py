import config
import crypto_utils
import key_manager


def test_envelope_encryption_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(config, "MASTER_KEY_PATH", tmp_path / "keys" / "master.key")
    key_manager.ensure_dirs()
    pem = key_manager.generate_user_keypair(99)
    packet = crypto_utils.encrypt_for_recipient(b"phi-simulation", pem.encode())
    plain = crypto_utils.decrypt_for_recipient(
        packet["ciphertext"], packet["nonce"], packet["wrapped_key"], 99
    )
    assert plain == b"phi-simulation"


def test_signature_detects_wrong_hash(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(config, "MASTER_KEY_PATH", tmp_path / "keys" / "master.key")
    key_manager.ensure_dirs()
    pem = key_manager.generate_user_keypair(7)
    digest = crypto_utils.sha256_hash(b"report")
    signature = crypto_utils.sign_hash(digest, 7)
    assert crypto_utils.verify_signature(digest, signature, pem.encode())
    other = crypto_utils.sha256_hash(b"tampered")
    assert not crypto_utils.verify_signature(other, signature, pem.encode())
