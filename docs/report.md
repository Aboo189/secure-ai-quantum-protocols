# Building Secure AI-Powered Quantum Protocols

**Mukhambetova Nursulu, Zamzami Abdulmuhaimin, Kabir Almat**  
**Report with practical implementation, 2026**

## Abstract

Artificial-intelligence services increasingly process confidential prompts, model outputs, personal data, credentials, and business knowledge. A future cryptographically relevant quantum computer could break widely deployed public-key systems based on integer factorization or discrete logarithms. This creates a “harvest now, decrypt later” risk: an attacker can record encrypted traffic today and decrypt it in the future. This project designs and implements a small educational hybrid post-quantum handshake (SAIQP/1) for an AI gateway. Key establishment combines X25519 with real ML-KEM-768 (FIPS 203); the gateway authenticates the transcript with a composite Ed25519 + ML-DSA-65 (FIPS 204) signature. The protocol authenticates algorithm negotiation, binds identities and application context to the transcript, refuses silent fallback, strictly validates a canonical wire format, performs mutual key confirmation, and protects AI traffic with per-direction AEAD keys. 59 automated tests and 14 live attack scenarios demonstrate the controls. An unsupervised AI monitor (Isolation Forest) analyses metadata-only handshake telemetry and flags clients under active attack with a mean precision and recall of 0.93 over ten simulated days, while remaining strictly advisory. The prototype is a teaching artifact; production systems should use TLS 1.3 with a standardized hybrid group.

**Keywords:** post-quantum cryptography, artificial intelligence, ML-KEM, hybrid key exchange, downgrade resistance, context binding, validation.

## 1. Introduction

AI-powered systems are not only models. They include clients, API gateways, retrieval systems, vector databases, model servers, logging platforms, identity providers, and external tools. Sensitive information crosses several trust boundaries. Encryption protects these flows, but current public-key mechanisms may not provide long-term confidentiality against quantum attacks.

NIST FIPS 203 standardizes the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM) in three parameter sets: ML-KEM-512, ML-KEM-768, and ML-KEM-1024. A KEM allows two parties to establish a shared secret over a public channel; the secret is then used with symmetric cryptography. This project uses ML-KEM-768 (NIST security category 3) because it is the parameter set deployed by default in hybrid TLS (X25519MLKEM768) and balances security and size. The implementation calls the real algorithm through the `cryptography` package (OpenSSL backend) behind a replaceable interface; an explicitly labelled non-PQ simulator remains only as a fallback for platforms without ML-KEM.

The research question is: **How can an AI service migrate toward post-quantum key establishment without introducing downgrade, fallback, cross-context, parsing, and key-confirmation weaknesses?**

The project objectives are to:

1. define the architecture and message flow before implementation;
2. state a realistic threat model and security assumptions;
3. design hybrid negotiation with explicit downgrade and fallback rules;
4. bind the negotiated algorithms, peer identities, purpose, and nonces to the cryptographic transcript;
5. strictly validate every protocol message;
6. provide runnable code and adversarial tests; and
7. distinguish an educational prototype from a production-ready protocol.

## 2. Standards and authoritative basis

The design is based on primary standards rather than inventing cryptographic primitives:

- **NIST FIPS 203** specifies ML-KEM and its parameter sets. It is the normative basis for the intended post-quantum KEM.
- **NIST FIPS 204** specifies ML-DSA, the module-lattice digital signature used here for post-quantum server authentication.
- **NIST SP 800-227** explains secure KEM use, including approved implementations, randomness, intermediate-value destruction, ephemeral-key handling, and key confirmation.
- **RFC 5869** specifies HKDF, the extract-and-expand KDF used to derive a fixed-length session key from combined secrets.
- **RFC 9180** specifies HPKE and illustrates an important design principle: public keys and protocol choices belong in the key-schedule context.
- **RFC 8446** (TLS 1.3) is the model for the transcript-hash key schedule, key confirmation (Finished), and AEAD record protection with implicit sequence numbers.
- **RFC 9954** describes hybrid key exchange in TLS 1.3 and treats the hybrid combination as a single negotiated key-exchange method. The intended goal is that the final key remains secure while at least one component remains secure.

These documents do not justify deploying this custom demonstration protocol. They guide its security controls. A production AI service should use a maintained standardized TLS implementation with a standardized hybrid group when available in its ecosystem.

## 3. Architecture and message flow

The system places a secure gateway between external AI clients and internal model services. The gateway terminates the protected channel, authenticates the client through the surrounding identity system, enforces policy, and forwards only authorized requests. Model servers and retrieval components remain on a separate protected internal network.

```mermaid
flowchart TD
    C[AI client] -->|hybrid protected channel| G[Secure AI gateway]
    G -->|authorized request| M[Model service]
    G -->|filtered retrieval| R[Vector database]
    G -->|security events, no secrets| S[SIEM]
    K[HSM or KMS] -->|identity keys| G
```

The handshake is:

```mermaid
sequenceDiagram
    participant C as Client
    participant G as AI gateway
    C->>G: ClientHello: version, context, offered suites, nonce, X25519 share, timestamp
    G->>C: ServerHello: selected suite, nonce, X25519 share, ML-KEM-768 public key, H(ClientHello), Ed25519+ML-DSA-65 signature
    C->>G: ClientFinish: ML-KEM ciphertext, client confirmation MAC
    G->>C: ServerFinish: server confirmation MAC
    C->>G: AEAD-protected AI request (ChaCha20-Poly1305)
    G->>C: AEAD-protected AI response
```

The protocol uses two component secrets. `SS_classical` comes from X25519 (ephemeral-ephemeral). `SS_pq` comes from ML-KEM-768: the gateway generates a fresh key pair per handshake, the client encapsulates to it. The key schedule is:

```
PRK   = HKDF-Extract(salt = SHA-256(transcript), IKM = len‖SS_classical ‖ len‖SS_pq)
K_i   = HKDF-Expand(PRK, "SAIQP/1 " ‖ label_i)
labels: client confirm, server confirm, c2s key, c2s iv, s2c key, s2c iv, exporter
```

Length prefixes prevent ambiguous concatenation. The transcript hash makes every key specific to this negotiation. Separate labels give each purpose an independent key: confirmation MAC keys are never reused for encryption, and each direction has its own AEAD key and IV, so a record cannot be reflected back to its sender.

## 4. Threat model

### 4.1 Assets

The protected assets are AI prompts and responses, personal and business data, model-system instructions, retrieval results, long-term identity credentials, session keys, algorithm policy, and the integrity of authorization decisions.

### 4.2 Adversary capabilities

The attacker can observe, delay, replay, reorder, drop, and modify network messages; initiate many handshakes; propose weaker algorithms; record traffic for future cryptanalysis; send malformed JSON and oversized fields; and attempt to reuse a valid exchange in a different application or identity context. A future attacker may possess a cryptographically relevant quantum computer.

### 4.3 Assumptions and exclusions

At least one hybrid key-establishment component remains secure, the HKDF and MAC remain secure, the endpoint implementation protects its secrets, authentication keys are provisioned correctly, and the random-number generator is trustworthy. The prototype does not solve endpoint malware, a fully compromised gateway, malicious model behavior, prompt injection inside authenticated application data, traffic analysis, denial of service, or implementation side channels. Those require additional system controls.

### 4.4 Main threats and mitigations

| Threat | Example | Mitigation in the prototype | Residual risk |
|---|---|---|---|
| Harvest now, decrypt later | Recorded AI traffic is decrypted after a quantum breakthrough | Hybrid secret: X25519 + real ML-KEM-768; ephemeral keys give forward secrecy | Library is not FIPS 140-3 validated in this build; Python cannot reliably erase secrets |
| Downgrade | Attacker deletes the hybrid offer or changes the selected suite | Offers and selection are authenticated in the transcript; hybrid-only policy | Misconfigured policy outside the protocol |
| Silent fallback | Server continues with classical-only exchange after PQ failure | Failure is fatal by default; no automatic fallback | Availability loss during migration |
| Context confusion | Handshake for inference is replayed as an admin session | Identities, app ID, purpose, version, suite, and nonces are bound | Incorrect context supplied by the application |
| Replay | Valid ClientHello or AEAD record is resent | 32-byte nonces, ±120 s timestamp window, bounded expiring replay cache, implicit record sequence numbers | Cache is per-process; a cluster needs a shared store |
| Parser differential | Duplicate keys or unknown fields are interpreted differently | Only the canonical encoding is accepted; duplicate keys, NaN, whitespace, unknown fields rejected | JSON is still not an ideal production wire format |
| Invalid ciphertext or mismatched key | Modified ML-KEM ciphertext (implicit rejection gives a different key, no error) | Mutual key confirmation before application data | Constant-time behaviour relies on the OpenSSL implementation |
| Server impersonation | Attacker answers with its own keys | Composite Ed25519 + ML-DSA-65 signature over the transcript, verified against pinned keys; both must verify | Pinning instead of a PKI; no client authentication in the protocol |
| Credential theft | Gateway signing key is copied | Production recommendation: HSM/KMS and rotation | Compromised gateway can still impersonate |

## 5. Downgrade and fallback policy

Migration creates a dangerous period in which some systems support hybrid algorithms and others do not. If a client merely lists algorithms and accepts any server choice, an active attacker may remove the stronger option. Therefore the offer and selection must be authenticated and included in the key schedule.

This project defines the hybrid combination as one suite: `X25519+ML-KEM-768+HKDF-SHA256` (on platforms without ML-KEM the suite is named `X25519+SIMULATED-ML-KEM-768-NOT-PQ+HKDF-SHA256`, so the simulator can never be mistaken for the real algorithm). Two explicit policies exist. Under `hybrid-required` (default) the client offers only the hybrid suite and the server refuses any handshake without it. Under `transitional` a legacy client that genuinely offers only `X25519+HKDF-SHA256` may connect, but the server emits a `classical_fallback` security event. If an attacker strips the hybrid suite from a hybrid-capable client's offer, the server's signed `H(ClientHello)` no longer matches what the client sent and the client aborts. The client also checks that the selected suite was offered and is allowed by its own policy.

Fallback is a policy decision, not an error-recovery side effect. For data requiring post-quantum protection, the secure behavior is “fail closed”: if hybrid negotiation fails, terminate the connection and produce a security event. If an organization temporarily permits classical-only operation for a low-risk service, it should use a separately named policy, explicit telemetry, a deadline, and an application-level indication. It must never silently retry after an attacker-induced failure.

## 6. Context binding and domain separation

A cryptographic exchange can be valid but valid for the wrong purpose. The prototype binds the following values:

- protocol name and version;
- application identifier;
- client and server identifiers;
- purpose, such as `ai-inference`;
- complete offered-suite list and selected suite;
- KEM implementation identity and signature algorithm;
- the ClientHello timestamp;
- client and server nonces;
- both ephemeral public values; and
- the KEM ciphertext.

The server signs the exact ClientHello bytes together with the unsigned ServerHello, using the FIPS 204 context string `SAIQP/1 server-hello` for domain separation. The ServerHello also carries the ClientHello hash. Both parties calculate the same canonical transcript. The transcript hash is the HKDF salt, the server confirmation additionally covers the ClientFinish, and protocol-specific labels separate every derived key. This prevents a valid value from one role or protocol stage from being accepted in another.

## 7. Validation rules

Cryptographic security depends on input handling. The prototype applies these rules before expensive or secret-dependent work whenever possible:

1. every message is decoded from bytes and must be the canonical encoding (sorted keys, no whitespace, ASCII, no NaN); duplicate keys are rejected;
2. every message has an exact set of allowed fields; unknown and missing fields are rejected;
3. serialized messages have a maximum size (16 KiB) and AEAD records a maximum of 64 KiB;
4. version, context, suite, KEM name and signature algorithm must match local policy; identifiers must match `[a-z0-9][a-z0-9._-]{0,63}`;
5. suite lists are 1–4 unique strings; timestamps must be integers inside the freshness window;
6. base64url input is decoded strictly and must round-trip;
7. nonces (32), X25519 shares (32), ML-KEM public keys (1184), ciphertexts (1088), signatures (64 + 3309) and MACs (32) have exact lengths;
8. low-order X25519 shares are rejected before the server signs anything;
9. the replay check happens before any expensive cryptography;
10. MAC comparisons are constant-time; each server handshake state can be finished only once; and
11. application data is not accepted until both key-confirmation checks succeed.

A production parser should additionally use a compact, schema-defined binary encoding, fuzz every state transition, and rely on the chosen protocol library's validated state machine.

## 8. Practical implementation

### 8.1 Repository components

| File | Responsibility |
|---|---|
| `src/wire.py` | canonical JSON encoder/decoder, strict base64url, `ProtocolError` with safe reason codes |
| `src/kem.py` | `KemBackend` interface, real `MlKem768`, labelled `SimulatedMlKem768` fallback |
| `src/auth.py` | composite Ed25519 + ML-DSA-65 server identity and verification |
| `src/keyschedule.py` | length-prefixed hybrid combiner and HKDF key schedule |
| `src/protocol.py` | client/server state machines, policies, replay cache, telemetry events |
| `src/channel.py` | ChaCha20-Poly1305 record layer with implicit sequence numbers |
| `src/anomaly.py`, `src/ai_monitor.py` | AI telemetry monitor and traffic simulation |
| `src/demo.py`, `src/attacks.py`, `src/bench.py` | demonstration, live attack catalogue, benchmark |
| `tests/` | 59 unit and adversarial tests |

All primitives come from the `cryptography` package (version 48 or later ships ML-KEM and ML-DSA in its PyPI wheels). No cryptographic primitive is implemented by hand.

### 8.2 Simulator fallback

If the installed OpenSSL build lacks ML-KEM, `default_kem()` falls back to `SimulatedMlKem768`, an X25519-based stand-in with the same interface. Its name, `SIMULATED-ML-KEM-768-NOT-PQ`, is bound into the suite and transcript, the demo prints a warning, and the tests that require the real algorithm are skipped rather than silently passing.

### 8.3 Running the project

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-ai.txt
python -m src.demo                  # one handshake + encrypted AI request
python -m src.attacks               # 14 attacks, all rejected
python -m src.ai_monitor            # AI monitor finds the attacked clients
python -m src.bench                 # cost of PQ protection
python -m unittest discover -s tests -v
```

### 8.4 Performance

Measured on a 2-core cloud VM (Python 3.13, OpenSSL 4.0, 300 handshakes each):

| Configuration | Median handshake | Bytes on the wire |
|---|---|---|
| Classical only (X25519 + Ed25519) | 0.36 ms | 970 |
| Hybrid KEM (X25519 + ML-KEM-768) + Ed25519 | 0.59 ms | 4,028 |
| Full PQ (hybrid KEM + Ed25519/ML-DSA-65) | 1.39 ms | 8,450 |

Post-quantum protection costs about one millisecond and ~7.5 KB per handshake. For an AI request whose model inference takes hundreds of milliseconds, this is negligible; the size increase matters more for constrained networks, and is dominated by the ML-DSA-65 signature (3,309 bytes).

## 9. Security tests and results

The suite has 59 tests grouped by property. Representative cases:

| Test group | Attack | Result | Property |
|---|---|---|---|
| Downgrade | strip hybrid suite from ClientHello | server: `downgrade` | fail-closed policy |
| Downgrade | strip offer under transitional policy | client: `transcript` | signed H(ClientHello) |
| Downgrade | change selected suite to classical | client: `downgrade` | authenticated negotiation |
| Context | purpose → `admin-control` / another allowed purpose | `context` | context binding |
| Authentication | attacker's own keys; flip a byte in Ed25519 or ML-DSA half | `auth` | composite signature |
| Key confirmation | modify ML-KEM ciphertext | `confirm` (decapsulation itself does not fail) | implicit rejection + confirmation |
| Replay | resend ClientHello; 1-hour-old ClientHello; finish state twice | `replay` / `stale` | freshness |
| Validation | unknown/missing field, duplicate key, bad length, low-order point, bool timestamp | `malformed` | strict parsing |
| Channel | tamper, replay, reorder, reflect record; wrong AAD | `record` | AEAD integrity |
| Key schedule | both secrets and transcript influence keys; all derived keys distinct | pass | combiner, separation |

All tests pass. Tests demonstrate expected behaviour but do not prove security: further work should include formal analysis (e.g. Tamarin or ProVerif), coverage-guided fuzzing, cross-implementation vectors and independent review.

## 10. AI-specific security considerations

Post-quantum transport does not make the AI system secure by itself. The gateway must still authenticate users, authorize models and tools, prevent excessive data access, isolate tenants, validate tool calls, limit retrieval scope, and minimize logging of prompts and secrets. Security telemetry should record protocol version, selected suite, failures, fallback-policy decisions, certificate identity, latency, and rate-limit events, but not session secrets, raw prompts, private keys, or decrypted sensitive content.

### 10.1 AI-assisted monitoring (implemented)

The gateway emits metadata-only events (`handshake_ok`, `handshake_failed` with a reason code, `classical_fallback`); no keys, nonces or prompts are logged, which a test verifies. `src/anomaly.py` aggregates them into 12 per-client features (failure rate, rate of each failure code, fallback rate, distinct purposes) and fits an unsupervised Isolation Forest. Each alert carries a human-readable explanation based on robust z-scores (e.g. “fail_downgrade = 0.41, normal ≈ 0”).

`src/ai_monitor.py` runs about 1,300 real handshakes for 60 clients; a man-in-the-middle attacks 8 of them (downgrade stripping, context confusion, ciphertext tampering, replay) while honest clients see benign failures (clock skew, corrupted packets). Over ten simulated days the detector reaches a mean precision of 0.93 and mean recall of 0.93 without labels. Typical errors are instructive: an honest client with clock skew is flagged, and an attacker who attacks rarely is missed. The data is synthetic, so these numbers show feasibility, not real-world accuracy.

The detector is advisory. An AI model must not choose cryptographic algorithms dynamically, generate security-critical randomness, override fail-closed policy, or approve its own security changes; it may only rank and explain alerts for an analyst. Deterministic policy and reviewed cryptographic libraries remain the control plane.

## 11. Limitations and production roadmap

The prototype is intentionally small. It is not a replacement for TLS; it authenticates the gateway with pinned keys instead of certificates and leaves client authentication to the surrounding identity system; it keeps replay state in one process; it has no key update or session resumption; Python cannot guarantee erasure of secrets from memory; the `cryptography` build used is not a FIPS 140-3 validated module; and it has not received formal verification or independent review.

A responsible roadmap is:

1. inventory all cryptographic dependencies and long-retention AI data;
2. classify connections by confidentiality lifetime and migration priority;
3. select standardized hybrid TLS capabilities supported by maintained libraries;
4. integrate a validated ML-KEM implementation and hardware-backed identity keys;
5. create compatibility and rollback plans with explicit, observable policy;
6. run known-answer, interoperability, fuzz, load, side-channel, and incident tests;
7. deploy in stages with downgrade telemetry and no silent fallback; and
8. remove transition-only classical modes by a documented deadline.

## 12. Conclusion

Secure post-quantum migration is not achieved by adding a new algorithm name. The surrounding protocol must authenticate negotiation, define fallback policy, bind the complete context, validate messages strictly, combine secrets unambiguously, and confirm possession of the same key. The project demonstrates these controls in a runnable AI-gateway handshake using real ML-KEM-768 and ML-DSA-65, shows 14 attacks being rejected, measures the cost of post-quantum protection at roughly one millisecond per handshake, and shows how AI can help defenders notice attacks without being trusted with cryptographic decisions. Its most important engineering lesson is also its limitation: production systems should use standardized, reviewed protocol implementations and validated ML-KEM providers, while custom prototypes should remain educational test beds.

## References

1. National Institute of Standards and Technology. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*. August 13, 2024. https://doi.org/10.6028/NIST.FIPS.203
2. National Institute of Standards and Technology. *FIPS 204: Module-Lattice-Based Digital Signature Standard*. August 13, 2024. https://doi.org/10.6028/NIST.FIPS.204
3. Alagic, Gorjan, et al. *NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms*. September 2025. https://doi.org/10.6028/NIST.SP.800-227
4. Krawczyk, Hugo, and Pasi Eronen. *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. May 2010. https://www.rfc-editor.org/rfc/rfc5869
5. Barnes, Richard, et al. *RFC 9180: Hybrid Public Key Encryption*. February 2022. https://www.rfc-editor.org/rfc/rfc9180
6. Stebila, Douglas, et al. *RFC 9954: Hybrid Key Exchange in TLS 1.3*. July 2026. https://www.rfc-editor.org/rfc/rfc9954
7. Rescorla, Eric. *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3*. August 2018. https://www.rfc-editor.org/rfc/rfc8446
8. Liu, Fei Tony, Kai Ming Ting, and Zhi-Hua Zhou. “Isolation Forest.” *Proc. IEEE ICDM*, 2008, pp. 413–422.
