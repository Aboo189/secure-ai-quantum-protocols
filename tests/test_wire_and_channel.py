import os
import unittest

from src.auth import ServerIdentity
from src.kem import default_kem
from src.protocol import Context, HybridClient, HybridServer, ServerConfig, run_handshake
from src.wire import MAX_MESSAGE, ProtocolError, b64, decode, encode, unb64


class Wire(unittest.TestCase):
    def test_roundtrip(self):
        msg = {"b": [1, 2], "a": "x"}
        self.assertEqual(decode(encode(msg)), msg)

    def test_duplicate_keys(self):
        with self.assertRaises(ProtocolError):
            decode(b'{"a":1,"a":2}')

    def test_non_canonical_whitespace_or_order(self):
        for raw in (b'{"a": 1}', b'{"b":1,"a":2}', b'{"a":1e0}', b'{"a":"\\u0041"}'):
            with self.assertRaises(ProtocolError):
                decode(raw)

    def test_nan_and_infinity(self):
        for raw in (b'{"a":NaN}', b'{"a":Infinity}'):
            with self.assertRaises(ProtocolError):
                decode(raw)

    def test_oversized(self):
        with self.assertRaises(ProtocolError):
            decode(b'{"a":"' + b"x" * MAX_MESSAGE + b'"}')

    def test_non_ascii_and_non_object(self):
        for raw in ('{"a":"é"}'.encode(), b"[1,2]", b"\xff\xfe"):
            with self.assertRaises(ProtocolError):
                decode(raw)

    def test_deep_nesting(self):
        with self.assertRaises(ProtocolError):
            decode(b'{"a":' + b"[" * 100_00 + b"]" * 100_00 + b"}")

    def test_base64_strict(self):
        good = b64(b"\x01" * 32)
        self.assertEqual(unb64(good, 32), b"\x01" * 32)
        for bad in (good + "=", good[:-1] + "!", good + "AA", 5, good.replace("A", "+")):
            with self.assertRaises(ProtocolError):
                unb64(bad, 32)


class Channel(unittest.TestCase):
    def setUp(self):
        identity = ServerIdentity()
        kem = default_kem()
        ctx = Context("ai-demo", "client-01", "gateway-01")
        c, s = run_handshake(HybridClient(identity.public(), kem, ctx),
                             HybridServer(identity, kem, ServerConfig("ai-demo", "gateway-01")))
        self.client, self.server = c.channel(), s.channel()

    def test_both_directions(self):
        self.assertEqual(self.server.open(self.client.seal(b"prompt")), b"prompt")
        self.assertEqual(self.client.open(self.server.seal(b"answer")), b"answer")

    def test_tampered_record(self):
        rec = bytearray(self.client.seal(b"prompt"))
        rec[0] ^= 1
        with self.assertRaises(ProtocolError):
            self.server.open(bytes(rec))

    def test_replayed_record(self):
        rec = self.client.seal(b"prompt")
        self.server.open(rec)
        with self.assertRaises(ProtocolError):
            self.server.open(rec)

    def test_reordered_records(self):
        first, second = self.client.seal(b"1"), self.client.seal(b"2")
        with self.assertRaises(ProtocolError):
            self.server.open(second)

    def test_reflection_to_sender_fails(self):
        rec = self.client.seal(b"prompt")
        with self.assertRaises(ProtocolError):
            self.client.open(rec)  # directions use different keys

    def test_aad_is_bound(self):
        rec = self.client.seal(b"prompt", aad=b"tenant=a")
        with self.assertRaises(ProtocolError):
            self.server.open(rec, aad=b"tenant=b")

    def test_ciphertext_hides_plaintext(self):
        secret = os.urandom(16).hex().encode()
        self.assertNotIn(secret, self.client.seal(secret))


if __name__ == "__main__":
    unittest.main()
