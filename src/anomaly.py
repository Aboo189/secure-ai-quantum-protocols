"""AI-assisted security monitoring of handshake telemetry.

The gateway emits metadata-only events (no keys, no prompts). This module
turns them into per-client feature vectors and uses an unsupervised
Isolation Forest to flag clients whose handshake behaviour looks like an
active attack (downgrade stripping, replay, context confusion, tampering).

Design rule: the model is ADVISORY. It produces ranked alerts with
explanations for an analyst; it never selects algorithms, never relaxes the
fail-closed policy and never blocks traffic on its own.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

import numpy as np

FAILURE_CODES = ["downgrade", "transcript", "context", "replay", "stale", "malformed",
                 "auth", "confirm"]
FEATURES = ["handshakes", "failure_rate", *[f"fail_{c}" for c in FAILURE_CODES],
            "classical_fallback", "distinct_purposes"]


def features_by_client(events: list[dict]) -> tuple[list[str], np.ndarray]:
    stats: dict[str, dict] = defaultdict(lambda: {"ok": 0, "fail": defaultdict(int),
                                                  "fallback": 0, "purposes": set()})
    for e in events:
        cid = e.get("client_id")
        if cid is None:
            continue
        s = stats[cid]
        if e.get("purpose"):
            s["purposes"].add(e["purpose"])
        if e["type"] == "handshake_ok":
            s["ok"] += 1
        elif e["type"] == "handshake_failed":
            s["fail"][e["code"]] += 1
        elif e["type"] == "classical_fallback":
            s["fallback"] += 1
    ids = sorted(stats)
    rows = []
    for cid in ids:
        s = stats[cid]
        fails = sum(s["fail"].values())
        total = s["ok"] + fails
        rows.append([total, fails / max(total, 1),
                     *[s["fail"][c] / max(total, 1) for c in FAILURE_CODES],
                     s["fallback"] / max(total, 1), len(s["purposes"])])
    return ids, np.array(rows, dtype=float)


@dataclass
class Alert:
    client_id: str
    score: float
    reasons: list[str]


class HandshakeAnomalyDetector:
    def __init__(self, contamination: float = 0.1, random_state: int = 0):
        try:
            from sklearn.ensemble import IsolationForest
        except ImportError as exc:
            raise SystemExit(
                "The AI monitor needs scikit-learn. Activate the virtual environment "
                "(source .venv/bin/activate) or run: pip install -r requirements-ai.txt"
            ) from exc
        self.model = IsolationForest(n_estimators=300, contamination=contamination,
                                     random_state=random_state)
        self._median = self._scale = None

    def fit(self, X: np.ndarray) -> "HandshakeAnomalyDetector":
        self.model.fit(X)
        self._median = np.median(X, axis=0)
        mad = np.median(np.abs(X - self._median), axis=0)
        self._scale = np.where(mad > 0, 1.4826 * mad, X.std(axis=0) + 1e-3)
        return self

    def explain(self, row: np.ndarray, top: int = 2) -> list[str]:
        z = (row - self._median) / self._scale
        order = np.argsort(-z)[:top]
        return [f"{FEATURES[i]}={row[i]:.2f} (normal ~{self._median[i]:.2f})"
                for i in order if z[i] > 3]

    def alerts(self, ids: list[str], X: np.ndarray) -> list[Alert]:
        scores = -self.model.score_samples(X)  # higher = more anomalous
        flagged = self.model.predict(X) == -1
        out = [Alert(cid, float(sc), self.explain(row))
               for cid, sc, row, f in zip(ids, scores, X, flagged) if f]
        return sorted(out, key=lambda a: -a.score)
