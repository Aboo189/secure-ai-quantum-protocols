"""Live attack demonstration: an active man-in-the-middle tries each attack
from the threat model and the protocol rejects it.

    python -m src.attacks
"""

from __future__ import annotations

import time

from . import wire
from .auth import ServerIdentity
from .kem import default_kem
from .protocol import (CLASSICAL_SUITE, Context, HybridClient, HybridServer, Policy,
                       ServerConfig, run_handshake)
from .wire import ProtocolError, decode, encode

KEM = default_kem()
IDENTITY = ServerIdentity()
CONFIG = ServerConfig("ai-demo", "gateway-01", frozenset({"ai-inference"}))
CTX = Context("ai-demo", "client-01", "gateway-01")


def rewrite(stage_wanted: str, change):
    def mitm(stage: str, data: bytes) -> bytes:
        if stage != stage_wanted:
            return data
        msg = decode(data)
        change(msg)
        return encode(msg)
    return mitm


def flip_char(value: str) -> str:
    return ("A" if value[10] != "A" else "B").join([value[:10], value[11:]])


def strip_hybrid(msg):
    msg["offered_suites"] = [CLASSICAL_SUITE]


def attack_replay():
    server = HybridServer(IDENTITY, KEM, CONFIG)
    ch = HybridClient(IDENTITY.public(), KEM, CTX).start()
    server.respond(ch)
    server.respond(ch)  # attacker re-sends a recorded ClientHello


def attack_stale():
    server = HybridServer(IDENTITY, KEM, CONFIG, clock=lambda: time.time() + 3600)
    server.respond(HybridClient(IDENTITY.public(), KEM, CTX).start())


def attack_impersonation():
    fake = ServerIdentity()  # attacker's own keys, not the pinned ones
    run_handshake(HybridClient(IDENTITY.public(), KEM, CTX), HybridServer(fake, KEM, CONFIG))


def attack_transitional_strip():
    server = HybridServer(IDENTITY, KEM, ServerConfig("ai-demo", "gateway-01",
                                                      policy=Policy.TRANSITIONAL))
    client = HybridClient(IDENTITY.public(), KEM, CTX, policy=Policy.TRANSITIONAL)
    run_handshake(client, server, rewrite("client_hello", strip_hybrid))


def plain(mitm):
    return lambda: run_handshake(HybridClient(IDENTITY.public(), KEM, CTX),
                                 HybridServer(IDENTITY, KEM, CONFIG), mitm)


ATTACKS = [
    ("Downgrade: strip hybrid suite from ClientHello", plain(rewrite("client_hello", strip_hybrid))),
    ("Downgrade under transitional policy (strip offer)", attack_transitional_strip),
    ("Downgrade: force classical suite in ServerHello",
     plain(rewrite("server_hello", lambda m: m.__setitem__("selected_suite", CLASSICAL_SUITE)))),
    ("Context confusion: purpose -> admin-control",
     plain(rewrite("client_hello", lambda m: m["context"].__setitem__("purpose", "admin-control")))),
    ("Context confusion in ServerHello",
     plain(rewrite("server_hello", lambda m: m["context"].__setitem__("purpose", "admin-control")))),
    ("Parser trick: unknown field 'debug': true",
     plain(rewrite("client_hello", lambda m: m.__setitem__("debug", True)))),
    ("Parser trick: duplicate JSON key",
     plain(lambda s, d: d[:-1] + b',"protocol":"SAIQP/0"}' if s == "client_hello" else d)),
    ("Replay of a recorded ClientHello", attack_replay),
    ("Stale ClientHello (1 hour old)", attack_stale),
    ("Server impersonation (attacker's own keys)", attack_impersonation),
    ("Tamper ML-DSA half of the server signature",
     plain(rewrite("server_hello", lambda m: m.__setitem__(
         "signature", m["signature"][:200] + flip_char(m["signature"][200:]))))),
    ("Tamper ML-KEM ciphertext (implicit rejection)",
     plain(rewrite("client_finish", lambda m: m.__setitem__(
         "kem_ciphertext", flip_char(m["kem_ciphertext"]))))),
    ("Tamper server key confirmation",
     plain(rewrite("server_finish", lambda m: m.__setitem__(
         "server_confirm", flip_char(m["server_confirm"]))))),
]


def main() -> None:
    print(f"KEM backend: {KEM.name}; server auth: {IDENTITY.public().algorithm}\n")
    blocked = 0
    for name, attack in ATTACKS:
        try:
            attack()
            print(f"  [FAIL]    {name}: attack was NOT detected")
        except ProtocolError as exc:
            blocked += 1
            print(f"  [BLOCKED] {name:52s} -> {exc.code}: {exc}")
    session_c, session_s = run_handshake(HybridClient(IDENTITY.public(), KEM, CTX),
                                         HybridServer(IDENTITY, KEM, CONFIG))
    c, s = session_c.channel(), session_s.channel()
    rec = c.seal(b"prompt")
    s.open(rec)
    try:
        s.open(rec)  # attacker re-sends a recorded encrypted AI request
        print(f"  [FAIL]    {'Replay of an encrypted AI request record'}: attack was NOT detected")
    except ProtocolError as exc:
        blocked += 1
        print(f"  [BLOCKED] {'Replay of an encrypted AI request record':52s} -> {exc.code}: {exc}")
    print(f"\n{blocked}/{len(ATTACKS) + 1} attacks rejected")


if __name__ == "__main__":
    main()
