"""Held-out synthetic evaluation. Run with python -m tests.evaluate."""
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix
from backend.risk import model, ordinary


def main():
    rng = np.random.default_rng(82)
    normal = ordinary(rng, 400)
    unusual = ordinary(rng, 160)
    unusual[:40, 0] = rng.integers(3, 9, 40)
    unusual[40:80, 1] = rng.integers(8, 26, 40)
    unusual[80:120, 4] = rng.integers(3, 8, 40)
    unusual[120:, 2] = rng.integers(0, 5, 40)
    unusual[120:, 3] = 1
    x = np.concatenate([normal, unusual])
    labels = [0]*len(normal) + [1]*len(unusual)
    prediction = (model.predict(x) == -1).astype(int)
    print("Generated holdout: 400 ordinary, 160 unusual. Independent RNG seed 82.")
    print(classification_report(labels, prediction, target_names=["ordinary","unusual"], digits=3))
    print("Rows are actual classes; columns are predicted classes [ordinary, unusual].")
    print(confusion_matrix(labels, prediction))


if __name__=="__main__":
    main()
