"""Train both models and write model.json and metrics.json. Needs scikit-learn.

Model 1 says scam or normal. Model 2 guesses the kind of scam and only sees scam messages.
"""
import csv
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
from pk_scam_sms_detector.rules import check_rules, kind_from_rules  # noqa: E402
from pk_scam_sms_detector.text import ngrams  # noqa: E402

# names that can be swapped without changing the meaning, to get more training messages
SWAPS = [["JazzCash", "Easypaisa", "SadaPay", "NayaPay"], ["TCS", "Leopards", "M&P", "Trax"], ["Jazz", "Zong", "Telenor", "Ufone"],
         ["HBL", "UBL", "MCB", "Meezan Bank", "Bank Alfalah"], ["Ali", "Usman", "Hamza", "Bilal"], ["Islamabad", "Lahore", "Karachi", "Peshawar"]]


def load(name):
    with open(ROOT / "data" / name, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t", quoting=csv.QUOTE_NONE))


def variant(text, rng):
    for group in SWAPS:
        for word in group:
            if re.search(rf"\b{re.escape(word)}\b", text):
                text = re.sub(rf"\b{re.escape(word)}\b", rng.choice([w for w in group if w != word]), text)
                break
    return re.sub(r"03\d{2}-?\d{7}", lambda m: f"03{rng.randint(0, 4)}{rng.randint(0, 9)}-{rng.randint(1000000, 9999999)}", text)


def expand(rows):
    """Each message plus up to two variants. The id keeps variants of one message in the same fold."""
    rng, out = random.Random(7), []
    for r in rows:
        texts = {r["text"], variant(r["text"], rng), variant(r["text"], rng)}
        out += [(t, r["label"] == "scam", r["category"], r["id"]) for t in sorted(texts)]
    return out


def vectorizer():
    return TfidfVectorizer(analyzer=ngrams, binary=True, min_df=2, max_features=6000)


def classifier():
    return LogisticRegression(C=5, max_iter=3000, class_weight="balanced")


def scores(y, pred):
    tn, fp, fn, tp = (int(x) for x in confusion_matrix(y, pred).ravel())
    return {"precision": round(precision_score(y, pred), 3), "recall": round(recall_score(y, pred), 3), "f1": round(f1_score(y, pred), 3),
            "tn": tn, "fp": fp, "fn": fn, "tp": tp}


def cross_validate(texts, y, groups):
    pred = np.empty(len(y), dtype=object)
    for a, b in GroupKFold(5).split(texts, y, groups):
        v = vectorizer()
        m = classifier().fit(v.fit_transform([texts[i] for i in a]), [y[i] for i in a])
        pred[b] = m.predict(v.transform([texts[i] for i in b]))
    return pred


def export(v, m):
    coef = m.coef_
    w = {g: [round(float(v.idf_[j] ** 2), 4), *(round(float(v.idf_[j] * c[j]), 4) for c in coef)] for g, j in v.vocabulary_.items()}
    return {"classes": [str(c) for c in m.classes_], "bias": [round(float(b), 4) for b in m.intercept_], "weights": dict(sorted(w.items()))}


def main():
    rows, hold = load("messages.tsv"), load("holdout.tsv")
    data = expand(rows)
    texts, y, groups = [d[0] for d in data], [int(d[1]) for d in data], [d[3] for d in data]
    metrics = {"messages": len(rows), "with_variants": len(data), "cv_model": scores(y, list(cross_validate(texts, y, groups)))}
    v = vectorizer()
    m = classifier().fit(v.fit_transform(texts), y)

    hy = [int(r["label"] == "scam") for r in hold]
    p = m.predict_proba(v.transform([r["text"] for r in hold]))[:, 1]
    strongest = [max([w for _, w, _ in check_rules(r["text"])], default=0) for r in hold]
    metrics["holdout_model"] = scores(hy, p >= 0.5)
    metrics["holdout_model_and_rules"] = scores(hy, np.maximum(p, strongest) >= 0.5)

    # kinds with too few examples can not be learned
    count = Counter(r["category"] for r in rows if r["label"] == "scam")
    scam = [d for d in data if d[1] and count[d[2]] >= 5]
    st, sk, sg = [d[0] for d in scam], [d[2] for d in scam], [d[3] for d in scam]
    pred = cross_validate(st, sk, sg)
    metrics["cv_kind_accuracy"] = round(float(np.mean([a == b for a, b in zip(pred, sk)])), 3)
    both = [kind_from_rules(check_rules(t)) or b for t, b in zip(st, pred)]
    metrics["cv_kind_accuracy_with_rules"] = round(float(np.mean([a == b for a, b in zip(both, sk)])), 3)
    kv = vectorizer()
    km = classifier().fit(kv.fit_transform(st), sk)

    out = {"scam": export(v, m), "kind": export(kv, km)}
    (ROOT / "src/pk_scam_sms_detector/model.json").write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    (ROOT / "data/metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    print(json.dumps(metrics, indent=1))
    print("kinds:", ", ".join(km.classes_))
    for r, a, s in zip(hold, p, strongest):
        if (max(a, s) >= 0.5) != (r["label"] == "scam"):
            print(f"wrong ({r['label']}, model {a:.2f}, rules {s}): {r['text'][:110]}")


if __name__ == "__main__":
    main()
