import unittest

try:
    import sklearn  # noqa: F401
    HAVE_SKLEARN = True
except ImportError:
    HAVE_SKLEARN = False


@unittest.skipUnless(HAVE_SKLEARN, "AI monitor needs scikit-learn (requirements-ai.txt)")
class AiMonitor(unittest.TestCase):
    def test_detector_finds_most_attacked_clients(self):
        from src.ai_monitor import simulate
        from src.anomaly import HandshakeAnomalyDetector, features_by_client
        events, attacked, _ = simulate(n_clients=40, n_attacked=5, seed=3)
        ids, X = features_by_client(events)
        alerts = HandshakeAnomalyDetector(contamination=0.15).fit(X).alerts(ids, X)
        flagged = {a.client_id for a in alerts}
        self.assertGreaterEqual(len(flagged & set(attacked)), 4)
        self.assertTrue(all(a.reasons for a in alerts if a.client_id in attacked))

    def test_features_contain_no_secrets(self):
        from src.anomaly import FEATURES
        self.assertFalse(any("key" in f or "prompt" in f for f in FEATURES))


if __name__ == "__main__":
    unittest.main()
