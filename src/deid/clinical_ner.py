"""Clinical NER model as a Presidio recognizer.

Default model: obi/deid_roberta_i2b2 (RoBERTa fine-tuned on the i2b2 2014 de-id corpus).
Alternative:   StanfordAIMI/stanford-deidentifier-base

The model is optional: if `transformers`/`torch` are not installed or the model cannot be
downloaded, `try_load_clinical_ner` returns None and the pipeline continues with Presidio +
custom recognizers (and says so in the logs).
"""
from __future__ import annotations

import logging
import re

from presidio_analyzer import EntityRecognizer, RecognizerResult

from .labels import LABEL_MAP

log = logging.getLogger(__name__)
_PREFIX = re.compile(r"^(?:[BILUES]-)")


class ClinicalNerRecognizer(EntityRecognizer):
    def __init__(self, model_name: str = "obi/deid_roberta_i2b2", device: int = -1,
                 min_score: float = 0.5, chunk_chars: int = 1500):
        self.model_name = model_name
        self.device = device
        self.min_score = min_score
        self.chunk_chars = chunk_chars
        self.pipe = None
        ents = sorted(set(LABEL_MAP.values()))
        super().__init__(supported_entities=ents, name="ClinicalNerRecognizer")

    def load(self):
        from transformers import pipeline  # imported lazily
        self.pipe = pipeline("token-classification", model=self.model_name,
                             aggregation_strategy="simple", device=self.device)

    def _chunks(self, text: str):
        """Split on line boundaries so each chunk fits in the model's 512-token window."""
        start = 0
        while start < len(text):
            end = min(len(text), start + self.chunk_chars)
            if end < len(text):
                nl = text.rfind("\n", start, end)
                if nl > start:
                    end = nl + 1
            yield start, text[start:end]
            start = end

    def analyze(self, text, entities, nlp_artifacts=None):
        if self.pipe is None:
            self.load()
        raw = []
        for offset, chunk in self._chunks(text):
            for ent in self.pipe(chunk):
                label = _PREFIX.sub("", ent["entity_group"]).upper()
                cat = LABEL_MAP.get(label)
                if cat is None or ent["score"] < self.min_score:
                    continue
                raw.append([ent["start"] + offset, ent["end"] + offset, cat, float(ent["score"])])
        # BILOU models come back as fragments (B-, I-, L-, U-): merge adjacent same-label pieces
        raw.sort()
        merged: list[list] = []
        for s, e, cat, sc in raw:
            if merged and merged[-1][2] == cat and s - merged[-1][1] <= 1:
                merged[-1][1] = max(merged[-1][1], e)
                merged[-1][3] = max(merged[-1][3], sc)
            else:
                merged.append([s, e, cat, sc])
        out = []
        for s, e, cat, sc in merged:
            while s < e and text[s].isspace():
                s += 1
            while e > s and text[e - 1] in " \n\t.,;:":
                e -= 1
            if e > s:
                out.append(RecognizerResult(cat, s, e, sc))
        return out


def try_load_clinical_ner(model_name: str, device: int = -1) -> ClinicalNerRecognizer | None:
    try:
        rec = ClinicalNerRecognizer(model_name=model_name, device=device)
        rec.load()
        log.info("Clinical NER model loaded: %s", model_name)
        return rec
    except Exception as exc:  # missing deps, no network, etc.
        log.warning("Clinical NER model '%s' not available (%s). Continuing with Presidio + "
                    "custom recognizers only.", model_name, exc.__class__.__name__)
        return None
