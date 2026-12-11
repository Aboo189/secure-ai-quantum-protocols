"""Hybrid key combiner and key schedule (HKDF-SHA-256, RFC 5869).

    PRK  = HKDF-Extract(salt = SHA-256(transcript),
                        IKM  = len||SS_classical || len||SS_pq)
    key_i = HKDF-Expand(PRK, "SAIQP/1 " + label_i, length_i)

Each purpose gets its own independent key (domain separation): the MAC keys
used for key confirmation are never reused for traffic encryption, and each
direction has its own AEAD key and IV.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

LABEL_PREFIX = b"SAIQP/1 "


def _len_prefixed(value: bytes) -> bytes:
    if len(value) > 0xFFFF:
        raise ValueError("secret too long")
    return len(value).to_bytes(2, "big") + value


def _expand(prk: bytes, label: bytes, length: int) -> bytes:
    return HKDFExpand(hashes.SHA256(), length, LABEL_PREFIX + label).derive(prk)


@dataclass(frozen=True)
class SessionKeys:
    client_confirm: bytes
    server_confirm: bytes
    c2s_key: bytes
    c2s_iv: bytes
    s2c_key: bytes
    s2c_iv: bytes
    exporter: bytes  # for the application (e.g. channel binding), never logged


def derive(ss_classical: bytes, ss_pq: bytes, transcript_hash: bytes) -> SessionKeys:
    ikm = _len_prefixed(ss_classical) + _len_prefixed(ss_pq)
    prk = hmac.new(transcript_hash, ikm, hashlib.sha256).digest()  # HKDF-Extract
    return SessionKeys(
        client_confirm=_expand(prk, b"client confirm", 32),
        server_confirm=_expand(prk, b"server confirm", 32),
        c2s_key=_expand(prk, b"c2s key", 32),
        c2s_iv=_expand(prk, b"c2s iv", 12),
        s2c_key=_expand(prk, b"s2c key", 32),
        s2c_iv=_expand(prk, b"s2c iv", 12),
        exporter=_expand(prk, b"exporter", 32),
    )


def confirm_tag(key: bytes, transcript: bytes) -> bytes:
    return hmac.new(key, transcript, hashlib.sha256).digest()
