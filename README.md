# Building Secure AI-Powered Quantum Protocols

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

University project by **Mukhambetova Nursulu**, **Zamzami Abdulmuhaimin** and **Kabir Almat** (2026).

**SAIQP/1** is an educational hybrid post-quantum handshake for an AI gateway. It protects AI prompts and responses against *harvest-now-decrypt-later* attacks and shows the protocol-level controls that are easy to get wrong during PQC migration: authenticated negotiation, downgrade resistance, explicit fallback policy, context binding, strict parsing, key confirmation and replay protection. An AI component watches handshake telemetry and flags clients under attack.

| | |
|---|---|
| Key exchange | X25519 **+ ML-KEM-768** (FIPS 203), combined with HKDF-SHA-256 |
| Gateway authentication | **Ed25519 + ML-DSA-65** (FIPS 204) composite signature, both must verify |
| AI traffic | ChaCha20-Poly1305, separate key and IV per direction, implicit sequence numbers |
| AI monitor | Isolation Forest over metadata-only telemetry, advisory only |
| Tests | 59 unit/adversarial tests, 14 live attack scenarios |

> This is a teaching artifact, not a replacement for TLS. Real systems should use TLS 1.3 with the standardized `X25519MLKEM768` hybrid group from a maintained library. All primitives here come from [`pyca/cryptography`](https://cryptography.io); none are implemented by hand.

## Handshake

```mermaid
sequenceDiagram
    participant C as AI client
    participant G as Secure AI gateway
    C->>G: ClientHello (context, offered suites, nonce, X25519 share, timestamp)
    G->>C: ServerHello (selected suite, X25519 share, ML-KEM-768 public key,<br/>H(ClientHello), Ed25519 + ML-DSA-65 signature)
    C->>G: ClientFinish (ML-KEM ciphertext, confirmation MAC)
    G->>C: ServerFinish (confirmation MAC)
    C->>G: AEAD-protected AI request
    G->>C: AEAD-protected AI response
```

```
PRK = HKDF-Extract(salt = SHA-256(transcript), IKM = len‖SS_X25519 ‖ len‖SS_ML-KEM)
keys = HKDF-Expand(PRK, "SAIQP/1 " + {client confirm | server confirm | c2s key | c2s iv | s2c key | s2c iv | exporter})
```

The session stays confidential as long as **either** X25519 **or** ML-KEM-768 is unbroken.

## Quick start

Python 3.10+ and `cryptography>=48` (its PyPI wheels include ML-KEM and ML-DSA).

```bash
python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-ai.txt

python -m src.demo                     # one handshake + encrypted AI request/response
python -m src.attacks                  # a MitM tries 14 attacks, all rejected
python -m src.ai_monitor               # AI monitor finds the attacked clients
python -m src.ai_monitor --evaluate    # precision/recall over 10 simulated days
python -m src.bench                    # latency and bytes: classical vs PQ
python -m unittest discover -s tests -v
```

If your OpenSSL build has no ML-KEM, the code falls back to `SimulatedMlKem768`, an X25519 stand-in whose name (`SIMULATED-ML-KEM-768-NOT-PQ`) is bound into the transcript; the demo warns and PQ-specific tests are skipped.

## What the attacks demo shows

| Attack | Detected by | Code |
|---|---|---|
| Strip hybrid suite from the offer | server policy `hybrid-required` | `downgrade` |
| Strip offer when the server is `transitional` | client: signed `H(ClientHello)` mismatch | `transcript` |
| Force classical suite in ServerHello | client: suite not offered / policy | `downgrade` |
| Change `purpose` to `admin-control` | server allow-list / client context check | `context` |
| Unknown field, duplicate JSON key | strict canonical decoder | `malformed` |
| Replay or stale ClientHello | replay cache + timestamp window | `replay` / `stale` |
| Server impersonation, tampered signature | composite signature vs pinned keys | `auth` |
| Tampered ML-KEM ciphertext | key confirmation (ML-KEM implicit rejection) | `confirm` |
| Replayed encrypted record | AEAD with implicit sequence number | `record` |

## Cost of post-quantum protection

| Configuration | Median handshake | Bytes on the wire |
|---|---|---|
| Classical only (X25519 + Ed25519) | 0.36 ms | 970 |
| Hybrid KEM + Ed25519 | 0.59 ms | 4,028 |
| Full PQ (hybrid KEM + Ed25519/ML-DSA-65) | 1.39 ms | 8,450 |

2-core cloud VM, Python 3.13, OpenSSL 4.0. Re-run with `python -m src.bench`.

## Project structure

```text
src/wire.py          canonical JSON wire format, strict base64url, ProtocolError codes
src/kem.py           KEM interface: real ML-KEM-768 + labelled simulator fallback
src/auth.py          composite Ed25519 + ML-DSA-65 server identity
src/keyschedule.py   hybrid combiner and HKDF key schedule
src/protocol.py      client/server state machines, policies, replay cache, telemetry
src/channel.py       AEAD record layer
src/anomaly.py       AI monitor (Isolation Forest + explanations)
src/ai_monitor.py    traffic simulation with a man-in-the-middle
src/demo.py  src/attacks.py  src/bench.py
tests/               59 tests
docs/report.md       full report (threat model, design, results)
```

## Limitations

Pinned server keys instead of a PKI; client authentication left to the surrounding identity system; replay cache is per-process; no key update or resumption; Python cannot guarantee erasure of secrets; not a FIPS 140-3 validated module; no formal verification. See section 11 of the [report](docs/report.md).

## References

- [NIST FIPS 203: ML-KEM](https://doi.org/10.6028/NIST.FIPS.203) · [NIST FIPS 204: ML-DSA](https://doi.org/10.6028/NIST.FIPS.204) · [NIST SP 800-227: Recommendations for KEMs](https://doi.org/10.6028/NIST.SP.800-227)
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) · [RFC 9180: HPKE](https://www.rfc-editor.org/rfc/rfc9180) · [RFC 9954: Hybrid Key Exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc9954)

## License

MIT, see [LICENSE](LICENSE).
