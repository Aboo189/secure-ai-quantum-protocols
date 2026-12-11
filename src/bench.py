"""Measure the cost of post-quantum protection: latency and bytes on the wire.

    python -m src.bench            # prints a table, writes docs/benchmark.json
"""

from __future__ import annotations

import json
import pathlib
import statistics
import time

from .auth import ServerIdentity
from .kem import MlKem768, REAL_MLKEM_AVAILABLE
from .protocol import Context, HybridClient, HybridServer, Policy, ServerConfig, run_handshake

CTX = Context("ai-demo", "client-01", "gateway-01")


def _one(identity, kem, policy):
    server = HybridServer(identity, kem or MlKem768(), ServerConfig("ai-demo", "gateway-01", policy=policy))
    client = HybridClient(identity.public(), kem, CTX, policy=policy)
    sizes = {}
    t = time.perf_counter()
    run_handshake(client, server, lambda s, d: sizes.__setitem__(s, len(d)) or d)
    return (time.perf_counter() - t) * 1000, sum(sizes.values())


def measure(n: int = 300) -> list[dict]:
    configs = [
        ("Classical only (X25519 + Ed25519)", ServerIdentity(use_mldsa=False), None, Policy.TRANSITIONAL),
        ("Hybrid KEM (X25519+ML-KEM-768) + Ed25519", ServerIdentity(use_mldsa=False), MlKem768(),
         Policy.HYBRID_REQUIRED),
        ("Full PQ (ML-KEM-768 + Ed25519/ML-DSA-65)", ServerIdentity(), MlKem768(), Policy.HYBRID_REQUIRED),
    ]
    results = []
    for name, identity, kem, policy in configs:
        for _ in range(20):  # warm-up
            _one(identity, kem, policy)
        runs = [_one(identity, kem, policy) for _ in range(n)]
        times = sorted(r[0] for r in runs)
        results.append({"config": name, "median_ms": round(statistics.median(times), 3),
                        "p95_ms": round(times[int(0.95 * len(times))], 3),
                        "handshake_bytes": runs[0][1]})
    return results


def main() -> None:
    if not REAL_MLKEM_AVAILABLE:
        raise SystemExit("benchmark needs real ML-KEM (cryptography with OpenSSL 3.5+)")
    results = measure()
    for r in results:
        print(f"{r['config']:45s} median {r['median_ms']:7.3f} ms   p95 {r['p95_ms']:7.3f} ms   "
              f"{r['handshake_bytes']:6d} bytes")
    out = pathlib.Path(__file__).resolve().parent.parent / "docs" / "benchmark.json"
    out.write_text(json.dumps(results, indent=2))
    print("written", out)


if __name__ == "__main__":
    main()
