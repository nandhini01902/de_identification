"""Detection metrics (token level, i2b2 style), leakage, consistency and round trip."""
from __future__ import annotations

import re
from collections import defaultdict

TOKEN = re.compile(r"\w+")


def _tokens(text: str):
    return [(m.start(), m.end()) for m in TOKEN.finditer(text)]


def _covered(tok, spans) -> bool:
    s, e = tok
    return any(s < sp_e and e > sp_s for sp_s, sp_e in spans)


def detection_metrics(docs: list[dict], predictions: list[list]) -> dict:
    """docs[i]['spans'] = gold [{start,end,label}], predictions[i] = [Span]. Label-agnostic
    for overall P/R (for redaction any PHI label is fine); recall is also broken down per gold label."""
    tp = fp = fn = 0
    cat_tot, cat_hit = defaultdict(int), defaultdict(int)
    leaked_entities, total_entities = 0, 0
    leaked_by_cat = defaultdict(int)
    for doc, preds in zip(docs, predictions):
        gold = [(g["start"], g["end"]) for g in doc["spans"]]
        pred = [(p.start, p.end) for p in preds]
        for tok in _tokens(doc["text"]):
            g, p = _covered(tok, gold), _covered(tok, pred)
            tp += g and p
            fp += (not g) and p
            fn += g and not p
        for gs in doc["spans"]:
            toks = [t for t in _tokens(doc["text"]) if t[0] >= gs["start"] and t[1] <= gs["end"]]
            hit = [_covered(t, pred) for t in toks]
            cat_tot[gs["label"]] += len(toks)
            cat_hit[gs["label"]] += sum(hit)
            total_entities += 1
            if not all(hit):
                leaked_entities += 1
                leaked_by_cat[gs["label"]] += 1
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f2 = 5 * p * r / (4 * p + r) if p + r else 0.0
    pages = len(docs)
    return {
        "recall": round(r, 4), "precision": round(p, 4), "f2": round(f2, 4),
        "tp_tokens": tp, "fp_tokens": fp, "fn_tokens": fn,
        "recall_per_category": {c: round(cat_hit[c] / cat_tot[c], 4) for c in sorted(cat_tot)},
        "gold_entities": total_entities, "leaked_entities": leaked_entities,
        "leaked_by_category": dict(leaked_by_cat), "pages": pages,
        "leakage_per_1000_pages": round(leaked_entities / pages * 1000, 2) if pages else 0.0,
    }


def literal_survivors(docs: list[dict], deid_texts: list[str], min_len: int = 4) -> int:
    """Second leakage check: how many gold PHI strings appear verbatim in the output."""
    n = 0
    for doc, out in zip(docs, deid_texts):
        for g in doc["spans"]:
            val = doc["text"][g["start"]:g["end"]]
            if len(val) >= min_len and re.search(rf"(?<!\w){re.escape(val)}(?!\w)", out):
                n += 1
    return n


def pseudonym_consistency(docs: list[dict], results: list, vault) -> dict:
    """For every gold entity mention that was replaced as a whole, group by
    (label, surface form, scope) and check all mentions received the same pseudonym.
    Name tokens are also checked individually (John Smith / Mr. Smith -> same surname)."""
    groups: dict[tuple, set] = defaultdict(set)
    counts: dict[tuple, int] = defaultdict(int)
    token_groups: dict[str, set] = defaultdict(set)
    token_counts: dict[str, int] = defaultdict(int)
    for doc, res in zip(docs, results):
        by_span = {(a["orig_start"], a["orig_end"]): a for a in res.alignment}
        for g in doc["spans"]:
            a = by_span.get((g["start"], g["end"]))
            if a is None:
                continue
            entry = vault.entries[a["entry_id"]]
            scope = doc.get("patient_id", doc["id"]) if g["label"] == "DATE" else "global"
            groups[(g["label"], entry["original"], scope)].add(entry["pseudonym"])
            counts[(g["label"], entry["original"], scope)] += 1
            if g["label"] == "PERSON":
                o = re.findall(r"[A-Za-z][A-Za-z'-]+", entry["original"])
                q = re.findall(r"[A-Za-z][A-Za-z'-]+", entry["pseudonym"])
                for ot, qt in zip(o, q):
                    token_groups[ot.lower()].add(qt.lower())
                    token_counts[ot.lower()] += 1
    # only entities mentioned 2+ times can be inconsistent
    multi = {k: v for k, v in groups.items() if counts[k] >= 2}
    toks = {k: v for k, v in token_groups.items() if token_counts[k] >= 2}
    ent_ok = sum(len(v) == 1 for v in multi.values())
    tok_ok = sum(len(v) == 1 for v in toks.values())
    total = len(multi) + len(toks)
    return {"entities_checked": len(multi), "entities_consistent": ent_ok,
            "name_tokens_checked": len(toks), "name_tokens_consistent": tok_ok,
            "consistency": round((ent_ok + tok_ok) / total, 4) if total else 1.0}
