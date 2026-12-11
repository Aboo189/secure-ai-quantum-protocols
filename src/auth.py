"""Server authentication with a composite (hybrid) signature.

The gateway signs the handshake transcript twice: with Ed25519 (classical)
and with ML-DSA-65 (FIPS 204, post-quantum). The client accepts only if
*both* signatures verify against keys it already trusts (pinned keys here,
certificates in production). Forging requires breaking both algorithms -
the same "at least one component holds" idea as the hybrid KEM.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .wire import ProtocolError

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
    _mldsa.MLDSA65PrivateKey.generate()
    REAL_MLDSA_AVAILABLE = True
except Exception:  # pragma: no cover - depends on the platform build
    _mldsa = None
    REAL_MLDSA_AVAILABLE = False

SIGNATURE_CONTEXT = b"SAIQP/1 server-hello"  # FIPS 204 context string
ED25519_SIG_LEN = 64
MLDSA65_SIG_LEN = 3309
MLDSA65_PUB_LEN = 1952


@dataclass(frozen=True)
class ServerPublicKeys:
    """What a client pins (or would extract from a certificate)."""

    ed25519: bytes
    mldsa65: bytes | None

    @property
    def algorithm(self) -> str:
        return "Ed25519+ML-DSA-65" if self.mldsa65 is not None else "Ed25519"

    @property
    def signature_len(self) -> int:
        return ED25519_SIG_LEN + (MLDSA65_SIG_LEN if self.mldsa65 is not None else 0)


class ServerIdentity:
    """Long-term gateway identity. In production these keys live in an HSM/KMS."""

    def __init__(self, use_mldsa: bool = True):
        self._ed = Ed25519PrivateKey.generate()
        self._ml = _mldsa.MLDSA65PrivateKey.generate() if (use_mldsa and REAL_MLDSA_AVAILABLE) else None

    def public(self) -> ServerPublicKeys:
        return ServerPublicKeys(
            ed25519=self._ed.public_key().public_bytes_raw(),
            mldsa65=self._ml.public_key().public_bytes_raw() if self._ml else None,
        )

    def sign(self, data: bytes) -> bytes:
        sig = self._ed.sign(SIGNATURE_CONTEXT + b"\x00" + data)
        if self._ml is not None:
            sig += self._ml.sign(data, SIGNATURE_CONTEXT)
        return sig


def verify(keys: ServerPublicKeys, data: bytes, signature: bytes) -> None:
    """Raise ProtocolError unless every component signature is valid."""
    if len(signature) != keys.signature_len:
        raise ProtocolError("bad signature length", "auth")
    try:
        Ed25519PublicKey.from_public_bytes(keys.ed25519).verify(
            signature[:ED25519_SIG_LEN], SIGNATURE_CONTEXT + b"\x00" + data)
        if keys.mldsa65 is not None:
            _mldsa.MLDSA65PublicKey.from_public_bytes(keys.mldsa65).verify(
                signature[ED25519_SIG_LEN:], data, SIGNATURE_CONTEXT)
    except InvalidSignature as exc:
        raise ProtocolError("server signature invalid", "auth") from exc
