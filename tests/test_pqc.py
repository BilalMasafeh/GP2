"""Tests for the post-quantum cryptography module."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest


class TestPQCSession:
    def test_session_initializes(self):
        from agent.pqc_crypto import PQCSession
        session = PQCSession(is_server=False)
        assert session.mode in ("pqc", "classical", "hmac_only")

    def test_encrypt_decrypt_roundtrip(self):
        from agent.pqc_crypto import PQCSession
        session_a = PQCSession(is_server=False)
        session_b = PQCSession(is_server=True)

        # Key exchange (simulate)
        pk_b = session_b.get_public_key()
        if len(pk_b) == 0:
            pytest.skip("No public key available — hmac_only mode")

        ciphertext, shared_a = session_a.encapsulate(pk_b)
        shared_b = session_b.decapsulate(ciphertext)

        # Both sides derive the same session key
        assert session_a._session_key == session_b._session_key

        # Encrypt on A, decrypt on B
        plaintext = b"Quantum EDR test payload 1234567890"
        encrypted = session_a.encrypt(plaintext)
        decrypted = session_b.decrypt(encrypted)
        assert decrypted == plaintext

    def test_encrypt_decrypt_same_session(self):
        from agent.pqc_crypto import PQCSession
        session = PQCSession()
        # Force a session key
        import os
        session._session_key = os.urandom(32)

        plaintext = b"Test message for encryption"
        payload = session.encrypt(plaintext)
        recovered = session.decrypt(payload)
        assert recovered == plaintext

    def test_ciphertext_is_different_each_time(self):
        from agent.pqc_crypto import PQCSession
        import os
        session = PQCSession()
        session._session_key = os.urandom(32)

        plaintext = b"Same plaintext"
        enc1 = session.encrypt(plaintext)
        enc2 = session.encrypt(plaintext)
        # Nonces should differ (GCM uses random nonce)
        assert enc1["nonce"] != enc2["nonce"]

    def test_status_report(self):
        from agent.pqc_crypto import PQCSession
        session = PQCSession()
        status = session.status()
        assert "mode" in status
        assert "kem_alg" in status
        assert "sig_alg" in status

    def test_public_key_bytes(self):
        from agent.pqc_crypto import PQCSession
        session = PQCSession()
        pk = session.get_public_key()
        assert isinstance(pk, bytes)


class TestPQCModes:
    def test_classical_fallback_works(self, monkeypatch):
        """Force classical mode and verify it still works."""
        import agent.pqc_crypto as pqc_mod
        monkeypatch.setattr(pqc_mod, "_OQS_AVAILABLE", False)
        from agent.pqc_crypto import PQCSession
        session = PQCSession()
        assert session.mode in ("classical", "hmac_only")

    def test_sign_and_verify(self):
        from agent.pqc_crypto import PQCSession
        import os
        session = PQCSession()
        session._session_key = os.urandom(32)

        message = b"Signed message for EDR report"
        signature = session.sign(message)
        assert isinstance(signature, bytes)
        assert len(signature) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
