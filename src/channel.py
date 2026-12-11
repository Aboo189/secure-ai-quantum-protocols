"""Protected application channel (AEAD records), TLS 1.3 style.

Each direction has its own ChaCha20-Poly1305 key and IV from the key
schedule. The nonce is IV XOR sequence number and the sequence number is
implicit, so a replayed, reordered, dropped or modified record fails
authentication.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .wire import ProtocolError

MAX_RECORD = 64 * 1024
MAX_SEQUENCE = 2**48  # rekey long before nonce reuse could ever happen


def _nonce(iv: bytes, seq: int) -> bytes:
    return bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))


class SecureChannel:
    def __init__(self, send_key: bytes, send_iv: bytes, recv_key: bytes, recv_iv: bytes):
        self._send, self._send_iv, self._send_seq = ChaCha20Poly1305(send_key), send_iv, 0
        self._recv, self._recv_iv, self._recv_seq = ChaCha20Poly1305(recv_key), recv_iv, 0

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        if len(plaintext) > MAX_RECORD:
            raise ProtocolError("record too large", "malformed")
        if self._send_seq >= MAX_SEQUENCE:
            raise ProtocolError("sequence exhausted; rekey required", "limit")
        record = self._send.encrypt(_nonce(self._send_iv, self._send_seq), plaintext, aad)
        self._send_seq += 1
        return record

    def open(self, record: bytes, aad: bytes = b"") -> bytes:
        if len(record) > MAX_RECORD + 16:
            raise ProtocolError("record too large", "malformed")
        try:
            plaintext = self._recv.decrypt(_nonce(self._recv_iv, self._recv_seq), record, aad)
        except InvalidTag as exc:
            raise ProtocolError("record authentication failed", "record") from exc
        self._recv_seq += 1
        return plaintext
