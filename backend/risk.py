"""Educational baseline trained exclusively on generated ordinary activity."""
import numpy as np
from sklearn.ensemble import IsolationForest

def ordinary(rng, size):
    return np.column_stack([rng.binomial(2, .12, size), rng.poisson(1.5, size),
                            rng.integers(6, 24, size), rng.binomial(1, .12, size),
                            rng.binomial(2, .08, size)])

model = IsolationForest(n_estimators=100, contamination=.05, random_state=42).fit(
    ordinary(np.random.default_rng(42), 1500))


def assess(failures, downloads, hour, new_device, denials):
    anomalous = model.predict([[failures, downloads, hour, int(new_device), denials]])[0] == -1
    reasons = []
    score = 0
    for flag, weight, reason in [(failures >= 3, 25, "Repeated login failures"),
                                 (downloads >= 6, 30, "Download burst"),
                                 (downloads >= 12, 35, "Sustained download burst"),
                                 (new_device, 30, "Unfamiliar device"),
                                 (denials >= 3, 20, "Repeated access denials"),
                                 (anomalous, 15, "Isolation Forest outlier")]:
        if flag:
            reasons.append(reason)
            score += weight
    return min(100, score), reasons
