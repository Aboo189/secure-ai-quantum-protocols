"""Simulate a day of gateway traffic and let the AI monitor find the attacks.

Every handshake below is a REAL protocol run (ML-KEM-768, ML-DSA-65). A
man-in-the-middle sits on the path of a few clients and attempts downgrade,
replay, context-confusion and tampering attacks; honest clients also see
occasional benign failures (clock skew, corrupted packets). The detector
gets no labels - it must find the attacked clients from telemetry alone.

    python -m src.ai_monitor
"""

from __future__ import annotations

import random
import time

from .anomaly import HandshakeAnomalyDetector, features_by_client
from .auth import ServerIdentity
from .kem import default_kem
from .protocol import (CLASSICAL_SUITE, Context, HybridClient, HybridServer, ServerConfig,
                       run_handshake)
from .wire import ProtocolError, decode, encode

APP, GW = "ai-demo", "gateway-01"
PURPOSES = ("ai-inference", "rag-search")


def _rewrite(stage_wanted, change):
    def mitm(stage, data):
        if stage != stage_wanted:
            return data
        m = decode(data)
        change(m)
        return encode(m)
    return mitm


def _corrupt(stage_wanted, rng):
    def mitm(stage, data):
        if stage != stage_wanted:
            return data
        i = rng.randrange(len(data))
        return data[:i] + bytes([data[i] ^ 0x01]) + data[i + 1:]
    return mitm


ATTACK_TYPES = {
    "downgrade-strip": lambda rng: _rewrite("client_hello",
                                            lambda m: m.__setitem__("offered_suites", [CLASSICAL_SUITE])),
    "context-confusion": lambda rng: _rewrite("client_hello",
                                              lambda m: m["context"].__setitem__("purpose", "admin-control")),
    "ciphertext-tamper": lambda rng: _corrupt("client_finish", rng),
}


def simulate(n_clients: int = 60, n_attacked: int = 8, seed: int = 7):
    rng = random.Random(seed)
    kem, identity = default_kem(), ServerIdentity()
    t0 = [time.time()]
    server = HybridServer(identity, kem, ServerConfig(APP, GW, frozenset(PURPOSES)),
                          clock=lambda: t0[0])
    clients = [f"client-{i:02d}" for i in range(n_clients)]
    attacked = dict(zip(rng.sample(clients, n_attacked),
                        [rng.choice(list(ATTACK_TYPES) + ["replay"]) for _ in range(n_attacked)]))
    handshakes = 0
    for cid in clients:
        purpose = rng.choice(PURPOSES)
        for _ in range(rng.randint(10, 30)):
            t0[0] += rng.uniform(1, 30)
            ctx = Context(APP, cid, GW, purpose)
            client = HybridClient(identity.public(), kem, ctx, clock=lambda: t0[0])
            # what happens on this connection
            mitm, skew = None, 0
            attack = attacked.get(cid)
            if attack and rng.random() < 0.45:
                if attack == "replay":
                    ch = client.start()
                    for _ in range(rng.randint(1, 3)):
                        try:
                            server.respond(ch)
                        except ProtocolError:
                            pass
                    handshakes += 1
                    continue
                mitm = ATTACK_TYPES[attack](rng)
            elif rng.random() < 0.04:  # benign noise: clock skew or line corruption
                if rng.random() < 0.5:
                    skew = rng.choice((-1, 1)) * 600
                else:
                    mitm = _corrupt("client_finish", rng)
            client.clock = (lambda s=skew: t0[0] + s)
            try:
                run_handshake(client, server, mitm)
            except ProtocolError:
                pass
            handshakes += 1
    return server.events, attacked, handshakes


def evaluate(seeds=range(10)) -> tuple[float, float]:
    """Average precision/recall over several independent simulated days."""
    precisions, recalls = [], []
    for seed in seeds:
        events, attacked, _ = simulate(seed=seed)
        ids, X = features_by_client(events)
        flagged = {a.client_id for a in
                   HandshakeAnomalyDetector(contamination=0.12, random_state=seed).fit(X).alerts(ids, X)}
        tp = len(flagged & set(attacked))
        precisions.append(tp / max(len(flagged), 1))
        recalls.append(tp / len(attacked))
    return sum(precisions) / len(precisions), sum(recalls) / len(recalls)


def main() -> None:
    import sys
    if "--evaluate" in sys.argv:
        p, r = evaluate()
        print(f"10 simulated days: mean precision {p:.2f}, mean recall {r:.2f}")
        return
    start = time.perf_counter()
    events, attacked, n = simulate()
    ids, X = features_by_client(events)
    detector = HandshakeAnomalyDetector(contamination=0.12).fit(X)
    alerts = detector.alerts(ids, X)
    flagged = {a.client_id for a in alerts}
    tp = len(flagged & set(attacked))
    print(f"{n} real handshakes, {len(events)} telemetry events, {len(ids)} clients "
          f"({time.perf_counter() - start:.1f} s)\n")
    print("Alerts (advisory - sent to the SOC, policy is NOT changed automatically):")
    for a in alerts:
        truth = f"ATTACKED ({attacked[a.client_id]})" if a.client_id in attacked else "benign"
        print(f"  {a.client_id}  score={a.score:.3f}  [{truth}]  " + "; ".join(a.reasons))
    missed = set(attacked) - flagged
    print(f"\nPrecision {tp}/{len(flagged)}   Recall {tp}/{len(attacked)}"
          + (f"   Missed: {sorted(missed)}" if missed else ""))


if __name__ == "__main__":
    main()
