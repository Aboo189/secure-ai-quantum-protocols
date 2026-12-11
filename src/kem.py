"""Key-encapsulation backends.

``MlKem768`` is the real FIPS 203 ML-KEM-768, provided by the ``cryptography``
package (OpenSSL 3.5+ backend). It is used by default.

``SimulatedMlKem768`` is kept only as a teaching / portability fallback for
environments whose OpenSSL has no ML-KEM. It is built from X25519 and is NOT
post-quantum secure; its name says so and is bound into the transcript, so it
can never be mistaken for the real algorithm.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

try:  # cryptography >= 47 with an OpenSSL that implements ML-KEM
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem
    _mlkem.MLKEM768PrivateKey.generate()
    REAL_MLKEM_AVAILABLE = True
except Exception:  # pragma: no cover - depends on the platform build
    _mlkem = None
    REAL_MLKEM_AVAILABLE = False


class KemBackend(Protocol):
    name: str
    public_key_len: int
    ciphertext_len: int

    def keygen(self) -> tuple[bytes, object]: ...
    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]: ...
    def decapsulate(self, ciphertext: bytes, private_key: object) -> bytes: ...


@dataclass(frozen=True)
class MlKem768:
    """Real ML-KEM-768 (FIPS 203, NIST security category 3)."""

    name: str = "ML-KEM-768"
    public_key_len: int = 1184
    ciphertext_len: int = 1088

    def keygen(self) -> tuple[bytes, object]:
        private = _mlkem.MLKEM768PrivateKey.generate()
        return private.public_key().public_bytes_raw(), private

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        if len(public_key) != self.public_key_len:
            raise ValueError("invalid ML-KEM-768 public key length")
        # from_public_bytes performs the FIPS 203 encapsulation-key check
        shared, ciphertext = _mlkem.MLKEM768PublicKey.from_public_bytes(public_key).encapsulate()
        return ciphertext, shared

    def decapsulate(self, ciphertext: bytes, private_key: object) -> bytes:
        if len(ciphertext) != self.ciphertext_len:
            raise ValueError("invalid ML-KEM-768 ciphertext length")
        # FIPS 203 "implicit rejection": a modified ciphertext does NOT raise,
        # it silently yields an unrelated pseudo-random secret. Key
        # confirmation is therefore what detects tampering.
        return private_key.decapsulate(ciphertext)


@dataclass(frozen=True)
class SimulatedMlKem768:
    """API-compatible stand-in built from X25519. NOT post-quantum."""

    name: str = "SIMULATED-ML-KEM-768-NOT-PQ"
    public_key_len: int = 32
    ciphertext_len: int = 32

    def keygen(self) -> tuple[bytes, X25519PrivateKey]:
        private = X25519PrivateKey.generate()
        return private.public_key().public_bytes_raw(), private

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        if len(public_key) != 32:
            raise ValueError("invalid simulated KEM public key length")
        ephemeral = X25519PrivateKey.generate()
        shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(public_key))
        return ephemeral.public_key().public_bytes_raw(), shared

    def decapsulate(self, ciphertext: bytes, private_key: X25519PrivateKey) -> bytes:
        if len(ciphertext) != 32:
            raise ValueError("invalid simulated KEM ciphertext length")
        return private_key.exchange(X25519PublicKey.from_public_bytes(ciphertext))


def default_kem() -> KemBackend:
    return MlKem768() if REAL_MLKEM_AVAILABLE else SimulatedMlKem768()
