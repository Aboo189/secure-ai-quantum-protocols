import time
import unittest

from src import keyschedule
from src.auth import REAL_MLDSA_AVAILABLE, ServerIdentity
from src.kem import REAL_MLKEM_AVAILABLE, MlKem768, SimulatedMlKem768, default_kem
from src.protocol import (CLASSICAL_SUITE, Context, HybridClient, HybridServer, Policy,
                          ReplayCache, ServerConfig, hybrid_suite, run_handshake)
from src.wire import ProtocolError, b64, decode, encode

IDENTITY = ServerIdentity()
CTX = Context("ai-demo", "client-01", "gateway-01")


def rewrite(stage_wanted, change):
    def mitm(stage, data):
        if stage != stage_wanted:
            return data
        msg = decode(data)
        change(msg)
        return encode(msg)
    return mitm


def flip(value: str, i: int = 10) -> str:
    return value[:i] + ("A" if value[i] != "A" else "B") + value[i + 1:]


class Base(unittest.TestCase):
    kem = default_kem()

    def make(self, server_policy=Policy.HYBRID_REQUIRED, client_policy=Policy.HYBRID_REQUIRED,
             purposes=frozenset({"ai-inference"}), identity=IDENTITY, client_kem="default",
             clock=time.time):
        cfg = ServerConfig("ai-demo", "gateway-01", purposes, server_policy)
        server = HybridServer(identity, self.kem, cfg, clock=clock)
        kem = self.kem if client_kem == "default" else client_kem
        client = HybridClient(IDENTITY.public(), kem, CTX, client_policy)
        return client, server

    def assertRejected(self, code, fn, *args):
        with self.assertRaises(ProtocolError) as cm:
            fn(*args)
        self.assertEqual(cm.exception.code, code, str(cm.exception))


class HappyPath(Base):
    def test_valid_handshake_keys_match(self):
        c, s = run_handshake(*self.make())
        self.assertEqual(c.keys, s.keys)
        self.assertEqual(c.suite, hybrid_suite(self.kem))
        self.assertEqual(s.context, CTX)

    @unittest.skipUnless(REAL_MLKEM_AVAILABLE, "needs real ML-KEM")
    def test_real_mlkem_is_used_by_default(self):
        self.assertIsInstance(default_kem(), MlKem768)
        self.assertIn("ML-KEM-768", hybrid_suite(default_kem()))
        self.assertNotIn("SIMULATED", hybrid_suite(default_kem()))

    @unittest.skipUnless(REAL_MLDSA_AVAILABLE, "needs real ML-DSA")
    def test_server_auth_is_composite(self):
        self.assertEqual(IDENTITY.public().algorithm, "Ed25519+ML-DSA-65")

    def test_simulator_backend_still_works_and_is_labelled(self):
        self.kem = SimulatedMlKem768()
        c, s = run_handshake(*self.make())
        self.assertIn("NOT-PQ", c.suite)

    def test_every_session_has_fresh_keys(self):
        a, _ = run_handshake(*self.make())
        b, _ = run_handshake(*self.make())
        self.assertNotEqual(a.keys, b.keys)

    def test_key_separation(self):
        c, _ = run_handshake(*self.make())
        k = c.keys
        keys = [k.client_confirm, k.server_confirm, k.c2s_key, k.s2c_key, k.exporter]
        self.assertEqual(len(set(keys)), len(keys))

    def test_combiner_depends_on_both_secrets(self):
        th = b"\x00" * 32
        base = keyschedule.derive(b"A" * 32, b"B" * 32, th)
        self.assertNotEqual(base, keyschedule.derive(b"X" * 32, b"B" * 32, th))
        self.assertNotEqual(base, keyschedule.derive(b"A" * 32, b"X" * 32, th))
        self.assertNotEqual(base, keyschedule.derive(b"A" * 32, b"B" * 32, b"\x01" * 32))

    def test_combiner_is_unambiguous(self):
        th = b"\x00" * 32
        self.assertNotEqual(keyschedule.derive(b"AB", b"C", th), keyschedule.derive(b"A", b"BC", th))

    def test_server_emits_no_secrets_in_telemetry(self):
        client, server = self.make()
        c, _ = run_handshake(client, server)
        blob = repr(server.events).encode()
        for secret in (c.keys.c2s_key, c.keys.exporter):
            self.assertNotIn(secret.hex().encode(), blob)
            self.assertNotIn(b64(secret).encode(), blob)


class Downgrade(Base):
    def test_strip_hybrid_from_offer_hybrid_required_server(self):
        self.assertRejected("downgrade", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__("offered_suites", [CLASSICAL_SUITE])))

    def test_strip_hybrid_from_offer_transitional_server_detected_by_client(self):
        client, server = self.make(server_policy=Policy.TRANSITIONAL, client_policy=Policy.TRANSITIONAL)
        self.assertRejected("transcript", run_handshake, client, server,
                            rewrite("client_hello", lambda m: m.__setitem__("offered_suites", [CLASSICAL_SUITE])))

    def test_selected_suite_changed_to_classical(self):
        self.assertRejected("downgrade", run_handshake, *self.make(),
                            rewrite("server_hello", lambda m: m.__setitem__("selected_suite", CLASSICAL_SUITE)))

    def test_hybrid_required_client_refuses_classical_even_if_signed(self):
        # client misconfigured to offer classical, but its policy forbids accepting it
        client, server = self.make(server_policy=Policy.TRANSITIONAL)
        client.offered_suites = lambda: [CLASSICAL_SUITE, hybrid_suite(self.kem)]
        server.kem = SimulatedMlKem768() if isinstance(self.kem, MlKem768) else MlKem768()
        self.assertRejected("downgrade", run_handshake, client, server)

    def test_legacy_classical_client_allowed_only_in_transitional_mode_and_logged(self):
        client, server = self.make(server_policy=Policy.TRANSITIONAL, client_policy=Policy.TRANSITIONAL,
                                   client_kem=None)
        c, s = run_handshake(client, server)
        self.assertEqual(c.suite, CLASSICAL_SUITE)
        self.assertIn("classical_fallback", [e["type"] for e in server.events])

    def test_legacy_classical_client_refused_when_hybrid_required(self):
        client, server = self.make(client_policy=Policy.TRANSITIONAL, client_kem=None)
        self.assertRejected("downgrade", run_handshake, client, server)

    def test_offer_replaced_with_weaker_kem(self):
        self.assertRejected("downgrade", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__(
                                "offered_suites", ["X25519+SIMULATED-ML-KEM-768-NOT-PQ+HKDF-SHA256"])))


class ContextBinding(Base):
    def test_purpose_not_allowed_by_server(self):
        self.assertRejected("context", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m["context"].__setitem__("purpose", "admin-control")))

    def test_purpose_swapped_to_another_allowed_purpose(self):
        client, server = self.make(purposes=frozenset({"ai-inference", "rag-search"}))
        self.assertRejected("context", run_handshake, client, server,
                            rewrite("client_hello", lambda m: m["context"].__setitem__("purpose", "rag-search")))

    def test_server_hello_context_modified(self):
        self.assertRejected("context", run_handshake, *self.make(),
                            rewrite("server_hello", lambda m: m["context"].__setitem__("purpose", "admin-control")))

    def test_wrong_server_identity_in_context(self):
        self.assertRejected("context", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m["context"].__setitem__("server_id", "other-gw")))


class Authentication(Base):
    def test_impersonation_with_attacker_keys(self):
        self.assertRejected("auth", run_handshake, *self.make(identity=ServerIdentity()))

    def test_tampered_ed25519_part(self):
        self.assertRejected("auth", run_handshake, *self.make(),
                            rewrite("server_hello", lambda m: m.__setitem__("signature", flip(m["signature"], 5))))

    @unittest.skipUnless(REAL_MLDSA_AVAILABLE, "needs real ML-DSA")
    def test_tampered_mldsa_part_alone_is_enough_to_reject(self):
        self.assertRejected("auth", run_handshake, *self.make(),
                            rewrite("server_hello", lambda m: m.__setitem__("signature", flip(m["signature"], 500))))

    def test_tampered_kem_public_key(self):
        self.assertRejected("auth", run_handshake, *self.make(),
                            rewrite("server_hello", lambda m: m.__setitem__("kem_public", flip(m["kem_public"]))))

    def test_tampered_server_nonce(self):
        self.assertRejected("auth", run_handshake, *self.make(),
                            rewrite("server_hello", lambda m: m.__setitem__("server_nonce", flip(m["server_nonce"]))))


class KeyConfirmation(Base):
    def test_tampered_kem_ciphertext_implicit_rejection(self):
        self.assertRejected("confirm", run_handshake, *self.make(),
                            rewrite("client_finish", lambda m: m.__setitem__("kem_ciphertext", flip(m["kem_ciphertext"]))))

    @unittest.skipUnless(REAL_MLKEM_AVAILABLE, "needs real ML-KEM")
    def test_mlkem_decapsulation_does_not_raise_on_bad_ciphertext(self):
        kem = MlKem768()
        pub, priv = kem.keygen()
        ct, ss = kem.encapsulate(pub)
        bad = bytes([ct[0] ^ 1]) + ct[1:]
        self.assertEqual(kem.decapsulate(ct, priv), ss)
        self.assertNotEqual(kem.decapsulate(bad, priv), ss)  # silently different

    def test_tampered_client_confirm(self):
        self.assertRejected("confirm", run_handshake, *self.make(),
                            rewrite("client_finish", lambda m: m.__setitem__("client_confirm", flip(m["client_confirm"]))))

    def test_tampered_server_confirm(self):
        self.assertRejected("confirm", run_handshake, *self.make(),
                            rewrite("server_finish", lambda m: m.__setitem__("server_confirm", flip(m["server_confirm"]))))

    def test_server_state_cannot_be_finished_twice(self):
        client, server = self.make()
        sh, pending = server.respond(client.start())
        cf = client.process_server_hello(sh)
        server.finish(cf, pending)
        self.assertRejected("replay", server.finish, cf, pending)


class ReplayAndFreshness(Base):
    def test_replayed_client_hello(self):
        client, server = self.make()
        ch = client.start()
        server.respond(ch)
        self.assertRejected("replay", server.respond, ch)

    def test_stale_client_hello(self):
        client, server = self.make(clock=lambda: time.time() + 3600)
        self.assertRejected("stale", server.respond, client.start())

    def test_replay_cache_is_bounded_and_fails_closed(self):
        cache = ReplayCache(window=120, max_entries=3)
        for i in range(3):
            cache.check_and_add(bytes([i]) * 32, now=1000)
        with self.assertRaises(ProtocolError) as cm:
            cache.check_and_add(b"\x09" * 32, now=1000)
        self.assertEqual(cm.exception.code, "overload")

    def test_replay_cache_expires_old_entries(self):
        cache = ReplayCache(window=120, max_entries=3)
        for i in range(3):
            cache.check_and_add(bytes([i]) * 32, now=1000)
        cache.check_and_add(b"\x09" * 32, now=1000 + 241)  # old entries purged
        self.assertEqual(len(cache), 1)


class Validation(Base):
    def test_unknown_field(self):
        self.assertRejected("malformed", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__("debug", True)))

    def test_missing_field(self):
        self.assertRejected("malformed", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.pop("timestamp")))

    def test_wrong_nonce_length(self):
        self.assertRejected("malformed", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__("client_nonce", b64(b"x" * 16))))

    def test_low_order_x25519_share(self):
        self.assertRejected("malformed", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__("client_x25519", b64(b"\x00" * 32))))

    def test_bool_timestamp_rejected(self):
        self.assertRejected("stale", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__("timestamp", True)))

    def test_too_many_suites(self):
        self.assertRejected("malformed", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m.__setitem__("offered_suites", ["a", "b", "c", "d", "e"])))

    def test_bad_identifier_characters(self):
        self.assertRejected("malformed", run_handshake, *self.make(),
                            rewrite("client_hello", lambda m: m["context"].__setitem__("client_id", "x\u0000y")))

    def test_failures_are_logged_with_reason_code(self):
        client, server = self.make()
        ch = client.start()
        server.respond(ch)
        with self.assertRaises(ProtocolError):
            server.respond(ch)
        self.assertEqual(server.events[-1]["code"], "replay")
        self.assertEqual(server.events[-1]["client_id"], "client-01")


if __name__ == "__main__":
    unittest.main()
