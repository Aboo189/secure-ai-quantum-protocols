"""SAIQP/1 - an educational authenticated hybrid post-quantum handshake
for an AI gateway.

Flow (all messages are canonical-JSON bytes, see wire.py):

    Client                                            Gateway
    ClientHello  {context, offered_suites, nonce,
                  X25519 share, timestamp}        -->
                                                  <-- ServerHello {selected suite, nonce,
                                                       X25519 share, ML-KEM public key,
                                                       H(ClientHello), Ed25519+ML-DSA signature}
    ClientFinish {ML-KEM ciphertext,
                  client confirmation MAC}        -->
                                                  <-- ServerFinish {server confirmation MAC}
    [AEAD-protected AI traffic in both directions]

This is a teaching artifact. Production systems should use TLS 1.3 with a
standardized hybrid group (e.g. X25519MLKEM768) from a maintained library.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import auth, keyschedule
from .channel import SecureChannel
from .kem import KemBackend
from .wire import ProtocolError, b64, decode, encode, require_fields, unb64

PROTOCOL = "SAIQP/1"
CLASSICAL_SUITE = "X25519+HKDF-SHA256"
NONCE_LEN = 32
X25519_LEN = 32
MAX_SUITES = 4
FRESHNESS_WINDOW = 120  # seconds a ClientHello is considered fresh
_IDENT = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

CLIENT_HELLO_FIELDS = {"protocol", "context", "offered_suites", "client_nonce",
                       "client_x25519", "timestamp"}
SERVER_HELLO_FIELDS = {"protocol", "context", "selected_suite", "server_nonce", "server_x25519",
                       "kem_name", "kem_public", "sig_alg", "client_hello_hash", "signature"}


def hybrid_suite(kem: KemBackend) -> str:
    return f"X25519+{kem.name}+HKDF-SHA256"


class Policy(Enum):
    HYBRID_REQUIRED = "hybrid-required"      # fail closed (default)
    TRANSITIONAL = "transitional"            # classical only for clients that offer nothing better


@dataclass(frozen=True)
class Context:
    """Who is talking to whom, for what. Bound into the transcript."""

    app_id: str
    client_id: str
    server_id: str
    purpose: str = "ai-inference"

    def as_dict(self) -> dict:
        return {"app_id": self.app_id, "client_id": self.client_id,
                "server_id": self.server_id, "purpose": self.purpose}

    @classmethod
    def from_dict(cls, obj: object) -> "Context":
        if not isinstance(obj, dict) or set(obj) != {"app_id", "client_id", "server_id", "purpose"}:
            raise ProtocolError("invalid context object", "malformed")
        if not all(isinstance(v, str) and _IDENT.match(v) for v in obj.values()):
            raise ProtocolError("invalid context value", "malformed")
        return cls(**obj)


@dataclass(frozen=True)
class ServerConfig:
    app_id: str
    server_id: str
    allowed_purposes: frozenset[str] = frozenset({"ai-inference"})
    policy: Policy = Policy.HYBRID_REQUIRED


@dataclass
class Session:
    role: str
    suite: str
    context: Context
    transcript_hash: bytes
    keys: keyschedule.SessionKeys = field(repr=False)

    def channel(self) -> SecureChannel:
        k = self.keys
        if self.role == "client":
            return SecureChannel(k.c2s_key, k.c2s_iv, k.s2c_key, k.s2c_iv)
        return SecureChannel(k.s2c_key, k.s2c_iv, k.c2s_key, k.c2s_iv)


class ReplayCache:
    """Remembers ClientHello nonces for the freshness window.

    Combined with the timestamp check, a replay is rejected either because the
    nonce is still remembered or because the hello is too old. The cache is
    bounded so an attacker cannot exhaust memory; when full it fails closed.
    """

    def __init__(self, window: int = FRESHNESS_WINDOW, max_entries: int = 100_000):
        self.window, self.max_entries = window, max_entries
        self._seen: OrderedDict[bytes, float] = OrderedDict()

    def check_and_add(self, nonce: bytes, now: float) -> None:
        while self._seen:
            oldest_nonce, inserted = next(iter(self._seen.items()))
            if inserted >= now - 2 * self.window:
                break
            self._seen.popitem(last=False)
        if nonce in self._seen:
            raise ProtocolError("replayed ClientHello", "replay")
        if len(self._seen) >= self.max_entries:
            raise ProtocolError("replay cache full", "overload")
        self._seen[nonce] = now

    def __len__(self) -> int:
        return len(self._seen)


def _check_suites(value: object) -> list[str]:
    if (not isinstance(value, list) or not (1 <= len(value) <= MAX_SUITES)
            or not all(isinstance(s, str) and 0 < len(s) <= 64 for s in value)
            or len(set(value)) != len(value)):
        raise ProtocolError("invalid offered suite list", "malformed")
    return value


def _x25519(private: X25519PrivateKey, public: bytes) -> bytes:
    try:
        return private.exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError as exc:  # low-order point -> all-zero secret
        raise ProtocolError("invalid X25519 share", "malformed") from exc


class HybridServer:
    """The secure AI gateway side."""

    def __init__(self, identity: auth.ServerIdentity, kem: KemBackend, config: ServerConfig,
                 clock: Callable[[], float] = time.time,
                 on_event: Callable[[dict], None] | None = None):
        self.identity, self.kem, self.config, self.clock = identity, kem, config, clock
        self.replay_cache = ReplayCache()
        self.events: list[dict] = []
        self._on_event = on_event

    # -- telemetry: safe metadata only, never keys, secrets or prompts ------
    def _emit(self, kind: str, ctx: Context | None, **extra) -> None:
        event = {"type": kind, "time": self.clock(),
                 "client_id": ctx.client_id if ctx else None,
                 "purpose": ctx.purpose if ctx else None, **extra}
        self.events.append(event)
        if self._on_event:
            self._on_event(event)

    def respond(self, client_hello: bytes) -> tuple[bytes, dict]:
        ctx = None
        try:
            hello = decode(client_hello)
            require_fields(hello, CLIENT_HELLO_FIELDS)
            ctx = Context.from_dict(hello["context"])
            return self._respond(client_hello, hello, ctx)
        except ProtocolError as exc:
            self._emit("handshake_failed", ctx, stage="client_hello", code=exc.code)
            raise

    def _respond(self, raw: bytes, hello: dict, ctx: Context) -> tuple[bytes, dict]:
        cfg = self.config
        if hello["protocol"] != PROTOCOL:
            raise ProtocolError("unsupported protocol version", "version")
        if ctx.app_id != cfg.app_id or ctx.server_id != cfg.server_id:
            raise ProtocolError("wrong application or server identity", "context")
        if ctx.purpose not in cfg.allowed_purposes:
            raise ProtocolError("purpose not allowed", "context")
        offered = _check_suites(hello["offered_suites"])
        ts = hello["timestamp"]
        now = self.clock()
        if type(ts) is not int or abs(now - ts) > FRESHNESS_WINDOW:
            raise ProtocolError("stale or invalid timestamp", "stale")
        nonce = unb64(hello["client_nonce"], NONCE_LEN)
        client_x = unb64(hello["client_x25519"], X25519_LEN)
        self.replay_cache.check_and_add(nonce, now)  # before any expensive work

        hybrid = hybrid_suite(self.kem)
        if hybrid in offered:
            selected = hybrid
        elif cfg.policy is Policy.TRANSITIONAL and CLASSICAL_SUITE in offered:
            selected = CLASSICAL_SUITE  # explicit, logged, never silent
            self._emit("classical_fallback", ctx, policy=cfg.policy.value)
        else:
            raise ProtocolError("no acceptable suite; downgrade refused", "downgrade")

        server_x = X25519PrivateKey.generate()
        ss_classical = _x25519(server_x, client_x)  # rejects low-order shares up front
        if selected == hybrid:
            kem_public, kem_private, kem_name = *self.kem.keygen(), self.kem.name
        else:
            kem_public, kem_private, kem_name = b"", None, "none"
        unsigned = {
            "protocol": PROTOCOL, "context": ctx.as_dict(), "selected_suite": selected,
            "server_nonce": b64(os.urandom(NONCE_LEN)),
            "server_x25519": b64(server_x.public_key().public_bytes_raw()),
            "kem_name": kem_name, "kem_public": b64(kem_public),
            "sig_alg": self.identity.public().algorithm,
            "client_hello_hash": b64(hashlib.sha256(raw).digest()),
        }
        signature = self.identity.sign(raw + encode(unsigned))
        server_hello = encode({**unsigned, "signature": b64(signature)})
        pending = {"ch": raw, "sh": server_hello, "ctx": ctx, "suite": selected,
                   "ss_classical": ss_classical, "kem_private": kem_private,
                   "used": False}
        return server_hello, pending

    def finish(self, client_finish: bytes, pending: dict) -> tuple[bytes, Session]:
        try:
            if pending["used"]:
                raise ProtocolError("handshake state already used", "replay")
            pending["used"] = True
            return self._finish(client_finish, pending)
        except ProtocolError as exc:
            self._emit("handshake_failed", pending["ctx"], stage="client_finish", code=exc.code)
            raise

    def _finish(self, raw: bytes, p: dict) -> tuple[bytes, Session]:
        msg = decode(raw)
        require_fields(msg, {"kem_ciphertext", "client_confirm"})
        if p["suite"] == CLASSICAL_SUITE:
            unb64(msg["kem_ciphertext"], 0)
            ss_pq = b""
        else:
            ciphertext = unb64(msg["kem_ciphertext"], self.kem.ciphertext_len)
            ss_pq = self.kem.decapsulate(ciphertext, p["kem_private"])
        ss_classical = p["ss_classical"]
        transcript = p["ch"] + p["sh"] + encode({"kem_ciphertext": msg["kem_ciphertext"]})
        th = hashlib.sha256(transcript).digest()
        keys = keyschedule.derive(ss_classical, ss_pq, th)
        received = unb64(msg["client_confirm"], 32)
        if not hmac.compare_digest(keyschedule.confirm_tag(keys.client_confirm, transcript), received):
            raise ProtocolError("client key confirmation failed", "confirm")
        server_confirm = keyschedule.confirm_tag(keys.server_confirm, transcript + raw)
        self._emit("handshake_ok", p["ctx"], suite=p["suite"])
        return (encode({"server_confirm": b64(server_confirm)}),
                Session("server", p["suite"], p["ctx"], th, keys))


class HybridClient:
    """The AI client side. Trusts the gateway's pinned public keys."""

    def __init__(self, server_keys: auth.ServerPublicKeys, kem: KemBackend | None, context: Context,
                 policy: Policy = Policy.HYBRID_REQUIRED, clock: Callable[[], float] = time.time):
        if kem is None and policy is Policy.HYBRID_REQUIRED:
            raise ValueError("a client without a KEM cannot require hybrid")
        self.server_keys, self.kem, self.context = server_keys, kem, context
        self.policy, self.clock = policy, clock
        self._x = X25519PrivateKey.generate()
        self._ch: bytes | None = None
        self._state: dict | None = None

    def offered_suites(self) -> list[str]:
        suites = [hybrid_suite(self.kem)] if self.kem else []
        if self.policy is Policy.TRANSITIONAL:
            suites.append(CLASSICAL_SUITE)
        return suites

    def start(self) -> bytes:
        self._ch = encode({
            "protocol": PROTOCOL, "context": self.context.as_dict(),
            "offered_suites": self.offered_suites(),
            "client_nonce": b64(os.urandom(NONCE_LEN)),
            "client_x25519": b64(self._x.public_key().public_bytes_raw()),
            "timestamp": int(self.clock()),
        })
        return self._ch

    def process_server_hello(self, server_hello: bytes) -> bytes:
        if self._ch is None or self._state is not None:
            raise ProtocolError("unexpected ServerHello", "state")
        reply = decode(server_hello)
        require_fields(reply, SERVER_HELLO_FIELDS)
        if reply["protocol"] != PROTOCOL:
            raise ProtocolError("unsupported protocol version", "version")
        if reply["context"] != self.context.as_dict():
            raise ProtocolError("server context mismatch", "context")
        selected = reply["selected_suite"]
        if selected not in self.offered_suites():
            raise ProtocolError("server selected a suite we did not offer", "downgrade")
        if self.policy is Policy.HYBRID_REQUIRED and selected == CLASSICAL_SUITE:
            raise ProtocolError("classical suite refused by policy", "downgrade")
        if unb64(reply["client_hello_hash"], 32) != hashlib.sha256(self._ch).digest():
            raise ProtocolError("ClientHello was modified in transit", "transcript")
        if reply["sig_alg"] != self.server_keys.algorithm:
            raise ProtocolError("unexpected signature algorithm", "auth")
        unb64(reply["server_nonce"], NONCE_LEN)
        server_x = unb64(reply["server_x25519"], X25519_LEN)
        unsigned = {k: v for k, v in reply.items() if k != "signature"}
        signature = unb64(reply["signature"], self.server_keys.signature_len)
        auth.verify(self.server_keys, self._ch + encode(unsigned), signature)

        if selected == CLASSICAL_SUITE:
            if reply["kem_name"] != "none":
                raise ProtocolError("unexpected KEM in classical suite", "malformed")
            unb64(reply["kem_public"], 0)
            ciphertext, ss_pq = b"", b""
        else:
            if reply["kem_name"] != self.kem.name:
                raise ProtocolError("KEM identity mismatch", "downgrade")
            kem_public = unb64(reply["kem_public"], self.kem.public_key_len)
            try:
                ciphertext, ss_pq = self.kem.encapsulate(kem_public)
            except ValueError as exc:
                raise ProtocolError("invalid KEM public key", "malformed") from exc
        ss_classical = _x25519(self._x, server_x)

        partial = {"kem_ciphertext": b64(ciphertext)}
        transcript = self._ch + server_hello + encode(partial)
        th = hashlib.sha256(transcript).digest()
        keys = keyschedule.derive(ss_classical, ss_pq, th)
        client_finish = encode({**partial, "client_confirm": b64(
            keyschedule.confirm_tag(keys.client_confirm, transcript))})
        self._state = {"keys": keys, "transcript": transcript, "th": th,
                       "suite": selected, "cf": client_finish}
        return client_finish

    def process_server_finish(self, server_finish: bytes) -> Session:
        if self._state is None:
            raise ProtocolError("unexpected ServerFinish", "state")
        st = self._state
        msg = decode(server_finish)
        require_fields(msg, {"server_confirm"})
        expected = keyschedule.confirm_tag(st["keys"].server_confirm, st["transcript"] + st["cf"])
        if not hmac.compare_digest(expected, unb64(msg["server_confirm"], 32)):
            raise ProtocolError("server key confirmation failed", "confirm")
        return Session("client", st["suite"], self.context, st["th"], st["keys"])


def run_handshake(client: HybridClient, server: HybridServer,
                  mitm: Callable[[str, bytes], bytes] | None = None) -> tuple[Session, Session]:
    """Drive a full handshake. ``mitm(stage, data)`` may modify any message,
    modelling an active network attacker."""
    tap = mitm or (lambda _stage, data: data)
    ch = tap("client_hello", client.start())
    sh, pending = server.respond(ch)
    cf = client.process_server_hello(tap("server_hello", sh))
    sf, server_session = server.finish(tap("client_finish", cf), pending)
    client_session = client.process_server_finish(tap("server_finish", sf))
    return client_session, server_session
