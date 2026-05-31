"""
Post-Quantum Cryptography for agent-server communications.
Implements CRYSTALS-Kyber (KEM) + CRYSTALS-Dilithium (signatures).
Falls back to classical X25519 + Ed25519 if liboqs is unavailable.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import struct
import time
from typing import Dict, Optional, Tuple

log = logging.getLogger(__name__)

# Try liboqs (NIST PQC)
try:
    import oqs
    _OQS_AVAILABLE = True
    log.info("liboqs available — PQC mode active")
except ImportError:
    _OQS_AVAILABLE = False
    log.warning("liboqs not available — falling back to classical X25519+Ed25519")


class PQCSession:
    """
    Hybrid PQC session:
    - Key encapsulation: Kyber-768 (preferred) or X25519 (fallback)
    - Signatures: Dilithium3 (preferred) or Ed25519 (fallback)
    - Symmetric encryption: AES-256-GCM (always)
    """

    KEM_ALG = "Kyber768"
    SIG_ALG = "Dilithium3"

    def __init__(self, is_server: bool = False):
        self.is_server = is_server
        self._kem_keypair: Optional[Tuple[bytes, bytes]] = None  # (pk, sk)
        self._sig_keypair: Optional[Tuple[bytes, bytes]] = None  # (pk, sk)
        self._shared_secret: Optional[bytes] = None
        self._session_key: Optional[bytes] = None
        self._mode = "pqc" if _OQS_AVAILABLE else "classical"
        self._generate_keypairs()

    def _generate_keypairs(self):
        if _OQS_AVAILABLE:
            self._generate_pqc_keypairs()
        else:
            self._generate_classical_keypairs()

    def _generate_pqc_keypairs(self):
        """Generate Kyber-768 KEM + Dilithium3 signature keypairs."""
        try:
            # KEM keypair
            with oqs.KeyEncapsulation(self.KEM_ALG) as kem:
                pk = kem.generate_keypair()
                sk = kem.export_secret_key()
                self._kem_keypair = (pk, sk)
                self._kem_alg = self.KEM_ALG

            # Signature keypair
            with oqs.Signature(self.SIG_ALG) as sig:
                pk = sig.generate_keypair()
                sk = sig.export_secret_key()
                self._sig_keypair = (pk, sk)
                self._sig_alg = self.SIG_ALG

            log.info(f"PQC keypairs generated: {self.KEM_ALG} + {self.SIG_ALG}")
        except Exception as e:
            log.warning(f"PQC keygen failed ({e}), falling back to classical")
            self._generate_classical_keypairs()

    def _generate_classical_keypairs(self):
        """X25519 + Ed25519 classical fallback."""
        try:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import (
                Encoding, PublicFormat, PrivateFormat, NoEncryption
            )
            kem_sk = X25519PrivateKey.generate()
            kem_pk = kem_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self._kem_keypair = (kem_pk, kem_sk)  # sk is the object here
            self._kem_alg = "X25519"

            sig_sk = Ed25519PrivateKey.generate()
            sig_pk = sig_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self._sig_keypair = (sig_pk, sig_sk)
            self._sig_alg = "Ed25519"

            self._mode = "classical"
            log.info("Classical keypairs generated: X25519 + Ed25519")
        except ImportError:
            # Final fallback: HMAC-SHA256 with random key (no asymmetric crypto)
            self._session_key = os.urandom(32)
            self._mode = "hmac_only"
            log.warning("No crypto library available — using HMAC-SHA256 only (insecure for production)")

    # ------------------------------------------------------------------
    # Key Exchange (Initiator side — agent)
    # ------------------------------------------------------------------

    def get_public_key(self) -> bytes:
        """Return KEM public key for transmission to server."""
        if self._kem_keypair:
            return self._kem_keypair[0]
        return b""

    def encapsulate(self, server_public_key: bytes) -> Tuple[bytes, bytes]:
        """
        KEM encapsulate: produce (ciphertext, shared_secret).
        Send ciphertext to server; shared_secret stays local.
        """
        if _OQS_AVAILABLE and self._mode == "pqc":
            with oqs.KeyEncapsulation(self.KEM_ALG) as kem:
                ciphertext, shared_secret = kem.encap_secret(server_public_key)
        else:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            eph_sk = X25519PrivateKey.generate()
            eph_pk_bytes = eph_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            server_pk = X25519PublicKey.from_public_bytes(server_public_key)
            shared_secret = eph_sk.exchange(server_pk)
            ciphertext = eph_pk_bytes  # ciphertext IS the ephemeral public key in X25519

        self._shared_secret = shared_secret
        self._session_key = hashlib.sha256(shared_secret).digest()
        return ciphertext, shared_secret

    def decapsulate(self, ciphertext: bytes) -> bytes:
        """
        KEM decapsulate (server side): recover shared_secret from ciphertext.
        """
        if _OQS_AVAILABLE and self._mode == "pqc":
            sk = self._kem_keypair[1]
            with oqs.KeyEncapsulation(self.KEM_ALG, sk) as kem:
                shared_secret = kem.decap_secret(ciphertext)
        else:
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
            server_sk = self._kem_keypair[1]  # the private key object
            client_eph_pk = X25519PublicKey.from_public_bytes(ciphertext)
            shared_secret = server_sk.exchange(client_eph_pk)

        self._shared_secret = shared_secret
        self._session_key = hashlib.sha256(shared_secret).digest()
        return shared_secret

    # ------------------------------------------------------------------
    # Encrypt / Decrypt (AES-256-GCM)
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> Dict:
        """Encrypt bytes, return dict with ciphertext + nonce + tag."""
        assert self._session_key, "Establish session key first"
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            nonce = os.urandom(12)
            aesgcm = AESGCM(self._session_key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)
            return {
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "nonce":      base64.b64encode(nonce).decode(),
                "mode":       self._mode,
            }
        except ImportError:
            # HMAC-only fallback (integrity only, no confidentiality)
            tag = hmac.new(self._session_key, plaintext, hashlib.sha256).digest()
            return {
                "ciphertext": base64.b64encode(plaintext).decode(),
                "nonce":      base64.b64encode(tag).decode(),
                "mode":       "hmac_only",
            }

    def decrypt(self, payload: Dict) -> bytes:
        assert self._session_key, "Establish session key first"
        ciphertext = base64.b64decode(payload["ciphertext"])
        nonce = base64.b64decode(payload["nonce"])
        if payload.get("mode") == "hmac_only":
            return ciphertext
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(self._session_key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    # ------------------------------------------------------------------
    # Digital Signature
    # ------------------------------------------------------------------

    def sign(self, message: bytes) -> bytes:
        """Sign message bytes. Returns signature."""
        if _OQS_AVAILABLE and self._mode == "pqc" and self._sig_keypair:
            sk = self._sig_keypair[1]
            with oqs.Signature(self.SIG_ALG, sk) as signer:
                return signer.sign(message)
        elif self._sig_keypair and self._mode == "classical":
            sk = self._sig_keypair[1]  # Ed25519PrivateKey object
            return sk.sign(message)
        else:
            return hmac.new(self._session_key or b"fallback-key", message, hashlib.sha256).digest()

    def verify(self, message: bytes, signature: bytes, sender_pk: bytes) -> bool:
        """Verify a signature from sender."""
        try:
            if _OQS_AVAILABLE and self._mode == "pqc":
                with oqs.Signature(self.SIG_ALG) as verifier:
                    return verifier.verify(message, signature, sender_pk)
            else:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                pk = Ed25519PublicKey.from_public_bytes(sender_pk)
                pk.verify(signature, message)
                return True
        except Exception:
            return False

    @property
    def mode(self) -> str:
        return self._mode

    def status(self) -> Dict:
        return {
            "mode": self._mode,
            "kem_alg": getattr(self, "_kem_alg", "none"),
            "sig_alg": getattr(self, "_sig_alg", "none"),
            "session_established": self._session_key is not None,
        }
