"""Detect scam SMS common in Pakistan (English, Urdu, Roman Urdu)."""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from functools import lru_cache
from importlib.resources import files

from .rules import check_rules, kind_from_rules
from .text import language, ngrams

__version__ = "1.0.0"
__all__ = ["Result", "check", "check_rules", "language", "probability"]


@dataclass
class Result:
    label: str          # scam, suspicious, normal
    score: float        # 0 to 1, the higher of model and rules
    model: float        # probability from the model alone
    kind: str           # guess of the scam type, empty for normal messages
    language: str
    reasons: list       # [{"rule": ..., "text": ...}]

    def to_dict(self):
        return asdict(self)


@lru_cache
def _model():
    return json.loads(files(__package__).joinpath("model.json").read_text(encoding="utf-8"))


def _linear(grams, part) -> list[float]:
    """Scores of a linear model on binary TF-IDF with L2 norm."""
    out = [0.0] * len(part["bias"])
    norm = 0.0
    for g in grams:
        row = part["weights"].get(g)
        if row:
            norm += row[0]
            for i, w in enumerate(row[1:]):
                out[i] += w
    norm = math.sqrt(norm) or 1
    return [b + x / norm for b, x in zip(part["bias"], out)]


def probability(text: str) -> float:
    return 1 / (1 + math.exp(-_linear(ngrams(text), _model()["scam"])[0]))


def scam_kind(text: str) -> str:
    part = _model()["kind"]
    scores = _linear(ngrams(text), part)
    return part["classes"][scores.index(max(scores))]


def check(text: str, sender: str = "") -> Result:
    """sender is optional: the number or name the SMS came from."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text is empty")
    p = probability(text)
    hits = check_rules(text, sender)
    score = max([p, *(w for _, w, _ in hits)])
    label = "scam" if score >= 0.75 else "suspicious" if score >= 0.5 else "normal"
    return Result(label, round(score, 3), round(p, 3), (kind_from_rules(hits) or scam_kind(text)) if label != "normal" else "", language(text),
                  [{"rule": i, "text": why} for i, _, why in hits])
