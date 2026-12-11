"""Re-identification risk: k-anonymity on quasi-identifiers + simulated linkage attack.

Release table = de-identified patient-level data (direct identifiers dropped, QIs generalised).
Quasi-identifiers: age at admission, gender, ZIP, admission date.

Linkage attack: an attacker holds an external registry (e.g. a voter roll) with
name, date of birth, gender and 5-digit ZIP for a share of the patients plus many
non-patients. For every released record the attacker finds registry people whose QIs are
compatible; if exactly one person matches, the attacker claims a re-identification.
Success rate = correct claims / released records.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date

import pandas as pd

MAX_LEVEL = {"age": 4, "zip": 3, "date": 3, "gender": 1}


# ------------------------------------------------------------------ generalisation
def gen_age(age: int, lvl: int) -> str:
    if age >= 90:
        return "90+"
    if lvl == 0:
        return str(age)
    width = {1: 5, 2: 10, 3: 20, 4: 90}[lvl]
    lo = (age // width) * width
    return f"{lo}-{min(lo + width - 1, 89)}"


def gen_zip(z: str, lvl: int) -> str:
    z = str(z).zfill(5)
    return {0: z, 1: z[:3] + "**", 2: z[:1] + "****", 3: "*****"}[lvl]


def gen_date(d: str, lvl: int) -> str:
    return {0: d, 1: d[:7], 2: d[:4], 3: "*"}[lvl]


def gen_gender(g: str, lvl: int) -> str:
    return g if lvl == 0 else "*"


QI_COLS = ["age_g", "gender_g", "zip_g", "admit_g"]


def generalize(df: pd.DataFrame, levels: dict) -> pd.DataFrame:
    out = pd.DataFrame({
        "patient_id": df["patient_id"],          # kept only for scoring; dropped before release
        "age_g": [gen_age(int(a), levels["age"]) for a in df["age"]],
        "gender_g": [gen_gender(g, levels["gender"]) for g in df["gender"]],
        "zip_g": [gen_zip(z, levels["zip"]) for z in df["zip"]],
        "admit_g": [gen_date(d, levels["date"]) for d in df["admit_date"]],
    })
    return out


def class_sizes(rel: pd.DataFrame) -> pd.Series:
    return rel.groupby(QI_COLS)["patient_id"].transform("count")


def k_anonymize(df: pd.DataFrame, k: int = 5, max_suppression: float = 0.05,
                start: dict | None = None) -> tuple[pd.DataFrame, dict, dict]:
    """Greedy full-domain generalisation, then suppression of residual small classes."""
    levels = dict(start or {"age": 2, "zip": 1, "date": 2, "gender": 0})
    order = ["date", "age", "zip", "gender"]  # preference when several moves tie
    while True:
        rel = generalize(df, levels)
        small = int((class_sizes(rel) < k).sum())
        if small / len(rel) <= max_suppression:
            break
        best = None
        for qi in order:
            if levels[qi] < MAX_LEVEL[qi]:
                trial = {**levels, qi: levels[qi] + 1}
                s = int((class_sizes(generalize(df, trial)) < k).sum())
                if best is None or s < best[0]:
                    best = (s, qi)
        if best is None:
            break
        levels[best[1]] += 1
    rel = generalize(df, levels)
    sizes = class_sizes(rel)
    released = rel[sizes >= k].reset_index(drop=True)
    info = {"levels": levels, "suppressed_records": int((sizes < k).sum()),
            "suppression_rate": round(float((sizes < k).mean()), 4)}
    return released, levels, info


def k_stats(rel: pd.DataFrame) -> dict:
    if rel.empty:
        return {"k_min": 0}
    sizes = rel.groupby(QI_COLS).size()
    per_rec = class_sizes(rel)
    return {"k_min": int(sizes.min()), "equivalence_classes": int(len(sizes)),
            "mean_class_size": round(float(sizes.mean()), 2),
            "records_unique": int((per_rec == 1).sum()),
            "prosecutor_risk_max": round(1.0 / float(sizes.min()), 4),
            "prosecutor_risk_avg": round(float((1.0 / per_rec).mean()), 4)}


# ------------------------------------------------------------------ linkage attack
def build_registry(patients: pd.DataFrame, decoys: pd.DataFrame, coverage: float = 0.7,
                   seed: int = 11) -> pd.DataFrame:
    known = patients.sample(frac=coverage, random_state=seed)
    reg = pd.concat([known, decoys], ignore_index=True)
    return reg[["patient_id", "first", "last", "dob", "gender", "zip"]].copy()


def _age_on(dob: date, ref: date) -> int:
    a = ref.year - dob.year
    return a - 1 if (ref.month, ref.day) < (dob.month, dob.day) else a


def linkage_attack(released: pd.DataFrame, levels: dict, registry: pd.DataFrame) -> dict:
    """Attacker generalises his registry the same way the release was generalised and links."""
    idx: dict[tuple, list] = defaultdict(list)
    reg_rows = registry.to_dict("records")
    for r in reg_rows:
        idx[(gen_gender(r["gender"], levels["gender"]), gen_zip(r["zip"], levels["zip"]))].append(r)

    def candidate_ages(r, admit_g: str) -> set[str]:
        dob = date.fromisoformat(r["dob"])
        if levels["date"] == 0:
            refs = [date.fromisoformat(admit_g)]
        elif levels["date"] == 1:
            y, m = map(int, admit_g.split("-"))
            refs = [date(y, m, 1), date(y, m, 28)]
        elif levels["date"] == 2:
            y = int(admit_g)
            refs = [date(y, 1, 1), date(y, 12, 31)]
        else:
            refs = [date(2022, 1, 1), date(2024, 12, 31)]
        lo, hi = _age_on(dob, refs[0]), _age_on(dob, refs[-1])
        return {gen_age(a, levels["age"]) for a in range(lo, hi + 1)}

    claims = correct = 0
    for rec in released.to_dict("records"):
        cands = [r for r in idx.get((rec["gender_g"], rec["zip_g"]), [])
                 if rec["age_g"] in candidate_ages(r, rec["admit_g"])]
        if len(cands) == 1:
            claims += 1
            correct += int(cands[0]["patient_id"] == rec["patient_id"])
    n = len(released)
    return {"released_records": n, "attacker_claims": claims, "correct_reidentifications": correct,
            "linkage_success_rate": round(correct / n, 4) if n else 0.0,
            "attack_precision": round(correct / claims, 4) if claims else 0.0,
            "registry_size": len(registry)}


def risk_report(patients: pd.DataFrame, decoys: pd.DataFrame, k: int = 5,
                max_suppression: float = 0.05) -> tuple[dict, pd.DataFrame]:
    registry = build_registry(patients, decoys)
    raw_levels = {"age": 0, "zip": 0, "date": 0, "gender": 0}
    raw = generalize(patients, raw_levels)
    before = {**k_stats(raw), **linkage_attack(raw, raw_levels, registry)}
    released, levels, info = k_anonymize(patients, k, max_suppression)
    after = {**k_stats(released), **info, **linkage_attack(released, levels, registry)}
    report = {"k_target": k, "quasi_identifiers": ["age", "gender", "zip", "admission date"],
              "before_generalisation": before, "after_generalisation": after}
    return report, released.drop(columns=["patient_id"])
