"""Utility check: does key clinical information survive de-identification?

A rule-based extractor pulls key fields (diagnoses, medications, doses, labs) from the
original and the de-identified text; both are scored against gold. Utility loss is the drop
in micro F1, in points (x100). Swap `KeyFieldExtractor` for your own extraction model
(medspaCy, scispaCy, an LLM, ...) - the scoring stays the same.
"""
from __future__ import annotations

import re

from .synth import DIAGNOSES, LABS, MEDICATIONS


class KeyFieldExtractor:
    def __init__(self, diagnoses=DIAGNOSES, medications=MEDICATIONS, labs=LABS):
        alt = lambda xs: "|".join(sorted((re.escape(x) for x in xs), key=len, reverse=True))  # noqa: E731
        self.dx_rx = re.compile(rf"\b({alt(diagnoses)})\b", re.I)
        self.med_rx = re.compile(rf"\b({alt(medications)})\b", re.I)
        self.dose_rx = re.compile(rf"\b({alt(medications)})\s+(\d+(?:\.\d+)?)\s*(mg|mcg|units|g|mL)\b", re.I)
        self.lab_rx = re.compile(rf"\b({alt(labs)})\s*(?:of|:|=)?\s*(\d+(?:\.\d+)?)\b", re.I)

    def extract(self, text: str) -> set[tuple[str, str]]:
        out = {("DIAGNOSIS", m.group(1).lower()) for m in self.dx_rx.finditer(text)}
        out |= {("MEDICATION", m.group(1).lower()) for m in self.med_rx.finditer(text)}
        out |= {("DOSE", f"{m.group(1).lower()} {m.group(2)} {m.group(3).lower()}") for m in self.dose_rx.finditer(text)}
        out |= {("LAB", f"{m.group(1).lower()} {m.group(2)}") for m in self.lab_rx.finditer(text)}
        return out


def _f1(pairs) -> dict:
    tp = fp = fn = 0
    for pred, gold in pairs:
        tp += len(pred & gold)
        fp += len(pred - gold)
        fn += len(gold - pred)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def utility_check(originals: list[str], deidentified: list[str], gold: list[list]) -> dict:
    ex = KeyFieldExtractor()
    golds = [{tuple(g) for g in gs} for gs in gold]
    before = _f1([(ex.extract(t), g) for t, g in zip(originals, golds)])
    after = _f1([(ex.extract(t), g) for t, g in zip(deidentified, golds)])
    return {"before": before, "after": after,
            "utility_loss_points": round((before["f1"] - after["f1"]) * 100, 2)}
