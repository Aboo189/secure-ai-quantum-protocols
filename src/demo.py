"""Run one complete handshake and exchange a protected AI request/response.

    python -m src.demo
"""

from __future__ import annotations

from .auth import ServerIdentity
from .kem import REAL_MLKEM_AVAILABLE, default_kem
from .protocol import Context, HybridClient, HybridServer, ServerConfig, run_handshake


def main() -> None:
    kem = default_kem()
    identity = ServerIdentity()
    config = ServerConfig(app_id="university-ai-demo", server_id="ai-gateway")
    context = Context("university-ai-demo", "student-client", "ai-gateway")

    server = HybridServer(identity, kem, config)
    client = HybridClient(identity.public(), kem, context)

    sizes = {}
    def measure(stage: str, data: bytes) -> bytes:
        sizes[stage] = len(data)
        return data

    client_session, server_session = run_handshake(client, server, mitm=measure)
    assert client_session.keys == server_session.keys

    to_gateway, to_client = client_session.channel(), server_session.channel()
    prompt = b"Summarise patient record #4471 for the on-call doctor."
    record = to_gateway.seal(prompt)
    assert to_client.open(record) == prompt
    answer = to_client.seal(b"Summary: stable, no new allergies.")
    assert to_gateway.open(answer).startswith(b"Summary")

    print("Handshake accepted")
    print("  suite          :", client_session.suite)
    print("  server auth    :", identity.public().algorithm)
    print("  context bound  :", context.as_dict())
    print("  transcript hash:", client_session.transcript_hash.hex()[:32] + "...")
    print("  message sizes  :", ", ".join(f"{k}={v} B" for k, v in sizes.items()))
    print("Session keys match on both sides: True")
    print(f"AI request sent encrypted ({len(record)} B record), response decrypted OK")
    if not REAL_MLKEM_AVAILABLE:
        print("WARNING: no ML-KEM in this OpenSSL build - using the NON-PQ simulator.")


if __name__ == "__main__":
    main()
