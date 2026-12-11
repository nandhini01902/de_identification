"""Command line interface.

  deid keygen                                   create a vault key
  deid synth     --out data/synthetic -n 500    synthetic notes + patients with gold labels
  deid deid      --in notes.jsonl --out out/    de-identify notes (text + manifest)
  deid reid      --in out/notes.deid.jsonl --user alice --out reid.jsonl
  deid redact    --in page.png --out page_redacted.png   (or a folder / .pdf)
  deid risk      --patients patients.csv --out out/
  deid evaluate  --out reports/                 run everything and score all 10 metrics
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

logging.getLogger("tldextract").setLevel(logging.CRITICAL)
logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
log = logging.getLogger("deid")

TARGETS = [  # metric key, label, comparison, target, display target
    ("recall", "PHI recall (overall)", ">=", 0.99, "≥ 0.99"),
    ("recall_min_category", "PHI recall (worst category)", ">=", 0.99, "≥ 0.99"),
    ("precision", "Precision", ">=", 0.90, "≥ 0.90"),
    ("f2", "F2 score", ">=", 0.97, "≥ 0.97"),
    ("leakage_per_1000_pages", "Leakage rate (PHI per 1,000 pages)", "trend", 0, "Trending to 0"),
    ("image_residual_rate", "Image residual rate (audited sample)", "==", 0.0, "0"),
    ("pseudonym_consistency", "Pseudonym consistency", ">=", 1.0, "100%"),
    ("round_trip_accuracy", "Round-trip accuracy", ">=", 1.0, "100%"),
    ("k_min", "k-anonymity (min class size)", ">=", 5, "k ≥ 5"),
    ("linkage_success_rate", "Linkage attack success rate", "<=", 0.01, "≤ 1%"),
    ("utility_loss_points", "Utility loss (key-field F1 points)", "<=", 2.0, "≤ 2 points"),
]


def _vault(path: Path, users=None):
    from .vault import ENV_KEY, PseudonymVault, generate_key
    key = os.environ.get(ENV_KEY)
    if not key:
        key_file = path.parent / "DEMO_vault.key"
        if key_file.exists():
            key = key_file.read_text().strip()
        else:
            key = generate_key()
            key_file.parent.mkdir(parents=True, exist_ok=True)
            key_file.write_text(key)
        log.warning("%s not set - using demo key in %s. Use a real secret store in production.",
                    ENV_KEY, key_file)
    return PseudonymVault(path, key=key, authorized_users=users)


def _detector(args):
    from .detector import PhiDetector
    return PhiDetector(spacy_model=args.spacy_model,
                       clinical_model=None if args.no_clinical_ner else args.clinical_model)


# ----------------------------------------------------------------------------- commands
def cmd_keygen(args):
    from .vault import generate_key
    print(generate_key())
    print("\nStore this securely, then:  export DEID_VAULT_KEY=<key>   (PowerShell: $env:DEID_VAULT_KEY=\"<key>\")",
          file=sys.stderr)


def cmd_synth(args):
    from .synth import generate
    print(json.dumps(generate(args.out, args.n, args.seed), indent=2))


def cmd_deid(args):
    from .pseudonymizer import Pseudonymizer
    from .synth import load_notes
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    vault = _vault(out / "vault.enc")
    ps = Pseudonymizer(vault, _detector(args))
    src = Path(args.inp)
    docs = load_notes(src) if src.suffix == ".jsonl" else [{"id": src.stem, "text": src.read_text(encoding="utf-8")}]
    with open(out / "notes.deid.jsonl", "w", encoding="utf-8") as f:
        for d, r in zip(docs, ps.deidentify_batch(docs)):
            f.write(json.dumps({"id": d["id"], "text": r.text, "manifest": r.manifest}) + "\n")
    vault.save()
    print(f"De-identified {len(docs)} document(s) -> {out / 'notes.deid.jsonl'} (vault: {out / 'vault.enc'})")


def cmd_reid(args):
    from .pseudonymizer import Pseudonymizer
    from .synth import load_notes
    vault = _vault(Path(args.vault), users=args.authorized.split(",") if args.authorized else None)
    ps = Pseudonymizer(vault)
    with open(args.out, "w", encoding="utf-8") as f:
        for d in load_notes(args.inp):
            f.write(json.dumps({"id": d["id"], "text": ps.reidentify(d["text"], d["manifest"], args.user)}) + "\n")
    print(f"Re-identified -> {args.out} (audit log: {vault.audit_log})")


def cmd_redact(args):
    from .image_redaction import redact_image, redact_pdf
    det = _detector(args)
    src, out = Path(args.inp), Path(args.out)
    if src.suffix.lower() == ".pdf":
        redact_pdf(src, det, out)
        print(f"Redacted PDF -> {out}")
        return
    files = sorted(p for p in src.iterdir() if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".tif", ".tiff")) \
        if src.is_dir() else [src]
    for f in files:
        dst = out / f"{f.stem}_redacted.png" if src.is_dir() else out
        r = redact_image(f, det, dst)
        print(f"{f.name}: {len(r.boxes)} boxes, {r.passes} pass(es) -> {dst}")


def cmd_risk(args):
    from .risk import risk_report
    from .synth import make_patients
    pts = pd.read_csv(args.patients, dtype={"zip": str})
    decoys = pd.DataFrame([p.to_row() for p in make_patients(len(pts) * args.decoy_factor, seed=args.seed + 99)])
    decoys["patient_id"] = "D" + decoys["patient_id"]
    report, released = risk_report(pts, decoys, k=args.k)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    released.to_csv(out / "release_k_anonymous.csv", index=False)
    (out / "risk_report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


# ----------------------------------------------------------------------------- evaluate
def cmd_evaluate(args):
    from .image_redaction import audit_residual, redact_image, render_page
    from .metrics import detection_metrics, literal_survivors, pseudonym_consistency
    from .pseudonymizer import Pseudonymizer
    from .risk import risk_report
    from .synth import generate, load_notes, make_patients
    from .utility import utility_check
    from .vault import AccessDenied

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    data_dir = Path(args.data) if args.data else out / "synthetic"
    if not (data_dir / "notes.jsonl").exists():
        log.info("Generating %d synthetic patients in %s", args.n, data_dir)
        generate(data_dir, args.n, args.seed)
    docs = load_notes(data_dir / "notes.jsonl")

    # 1) detection + pseudonymisation -----------------------------------------------
    det = _detector(args)
    vault_path = out / "vault.enc"
    if vault_path.exists():
        vault_path.unlink()  # fresh vault so the run is reproducible
    vault = _vault(vault_path, users=["authorized_analyst"])
    ps = Pseudonymizer(vault, det)
    log.info("De-identifying %d notes with %s", len(docs), det.sources)
    results = ps.deidentify_batch(docs)
    vault.save()
    with open(out / "notes.deid.jsonl", "w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps({"id": r.doc_id, "text": r.text, "manifest": r.manifest}) + "\n")
    det_m = detection_metrics(docs, [r.spans for r in results])
    survivors = literal_survivors(docs, [r.text for r in results])

    # 2) consistency + round trip ------------------------------------------------------
    vault2 = _vault(vault_path, users=["authorized_analyst"])  # reload from encrypted disk
    ps2 = Pseudonymizer(vault2)
    cons = pseudonym_consistency(docs, results, vault2)
    rt_ok = sum(ps2.reidentify(r.text, r.manifest, "authorized_analyst") == d["text"]
                for d, r in zip(docs, results))
    try:
        ps2.reidentify(results[0].text, results[0].manifest, "intruder")
        access_control = "FAILED - unauthorised user could re-identify"
    except AccessDenied:
        access_control = "OK - unauthorised user denied and logged"
    try:
        from .vault import PseudonymVault, generate_key
        PseudonymVault(vault_path, key=generate_key())
        wrong_key = "FAILED - vault opened with wrong key"
    except AccessDenied:
        wrong_key = "OK - wrong key cannot open vault"

    # 3) images ------------------------------------------------------------------------
    img_dir = out / "images"
    n_img = min(args.images, len(docs))
    residual_pages, residual_words, gold_words = 0, 0, 0
    for d in docs[:n_img]:
        page = img_dir / f"{d['id']}.png"
        gold = render_page(d["text"], d["spans"], page)
        red = redact_image(page, det, img_dir / f"{d['id']}_redacted.png")
        res = audit_residual(red.out_path, gold, page)
        gold_words += len(gold)
        residual_words += len(res)
        residual_pages += bool(res)
    img_m = {"audited_pages": n_img, "gold_phi_words": gold_words, "residual_words": residual_words,
             "pages_with_residual": residual_pages,
             "image_residual_rate": round(residual_pages / n_img, 4) if n_img else 0.0}

    # 4) re-identification risk ----------------------------------------------------------
    pts = pd.read_csv(data_dir / "patients.csv", dtype={"zip": str})
    decoys = pd.DataFrame([p.to_row() for p in make_patients(len(pts) * 3, seed=args.seed + 99)])
    decoys["patient_id"] = "D" + decoys["patient_id"]
    risk, released = risk_report(pts, decoys, k=args.k)
    released.to_csv(out / "release_k_anonymous.csv", index=False)
    deid_blob = "\n".join(r.text for r in results)
    import re as _re
    found = lambda v: _re.search(rf"(?<![\w-]){_re.escape(str(v))}(?![\w-])", deid_blob) is not None  # noqa: E731
    direct_hits = sum(1 for _, p in pts.iterrows()
                      if found(f"{p['first']} {p['last']}") or found(f"{str(p['last']).upper()}, {p['first']}")
                      or found(p["ssn"]) or found(p["mrn"]))
    risk["direct_identifier_linkage_on_notes"] = {
        "patients": len(pts), "patients_with_name_ssn_or_mrn_in_output": direct_hits}

    # 5) utility --------------------------------------------------------------------------
    util = utility_check([d["text"] for d in docs], [r.text for r in results],
                         [d.get("key_fields", []) for d in docs])

    # ----------------------------------------------------------------------- report
    values = {
        "recall": det_m["recall"], "recall_min_category": min(det_m["recall_per_category"].values()),
        "precision": det_m["precision"], "f2": det_m["f2"],
        "leakage_per_1000_pages": det_m["leakage_per_1000_pages"],
        "image_residual_rate": img_m["image_residual_rate"],
        "pseudonym_consistency": cons["consistency"],
        "round_trip_accuracy": round(rt_ok / len(docs), 4),
        "k_min": risk["after_generalisation"]["k_min"],
        "linkage_success_rate": risk["after_generalisation"]["linkage_success_rate"],
        "utility_loss_points": util["utility_loss_points"],
    }
    hist_path = out / "leakage_history.csv"
    history = list(csv.DictReader(open(hist_path))) if hist_path.exists() else []
    prev = [float(h["leakage_per_1000_pages"]) for h in history]
    with open(hist_path, "a", newline="") as f:
        w = csv.writer(f)
        if not history:
            w.writerow(["timestamp", "docs", "leakage_per_1000_pages"])
        w.writerow([datetime.now(timezone.utc).isoformat(timespec="seconds"), len(docs),
                    values["leakage_per_1000_pages"]])

    rows = []
    for key, label, op, tgt, disp in TARGETS:
        v = values[key]
        if op == ">=":
            ok = v >= tgt
        elif op == "<=":
            ok = v <= tgt
        elif op == "==":
            ok = v == tgt
        else:  # trend: pass if zero or not higher than the previous run
            ok = v == 0 or (bool(prev) and v <= prev[-1])
        rows.append({"metric": label, "value": v, "target": disp, "pass": bool(ok)})

    full = {"run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "documents": len(docs), "detector_sources": det.sources,
            "runtime_seconds": round(time.time() - t0, 1), "scorecard": rows,
            "detection": det_m, "literal_phi_strings_surviving": survivors,
            "pseudonyms": {**cons, "round_trip_docs_ok": rt_ok, "access_control": access_control,
                           "wrong_key": wrong_key},
            "images": img_m, "risk": risk, "utility": util, "leakage_history": prev + [values["leakage_per_1000_pages"]]}
    (out / "validation_report.json").write_text(json.dumps(full, indent=2))
    (out / "validation_report.md").write_text(_markdown(full))
    print(_markdown(full))
    sys.exit(0 if all(r["pass"] for r in rows) else 1)


def _fmt(v):
    return f"{v:.4f}" if isinstance(v, float) else str(v)


def _markdown(r: dict) -> str:
    L = [f"# De-identification validation report", "",
         f"Run: {r['run_at']} · documents: {r['documents']} · sources: {', '.join(r['detector_sources'])} · "
         f"runtime: {r['runtime_seconds']} s", "",
         "## Scorecard", "", "| Metric | Value | Target | Result |", "|---|---|---|---|"]
    for row in r["scorecard"]:
        L.append(f"| {row['metric']} | {_fmt(row['value'])} | {row['target']} | {'PASS' if row['pass'] else 'FAIL'} |")
    d = r["detection"]
    L += ["", "## Detection", "", f"Token-level TP/FP/FN: {d['tp_tokens']} / {d['fp_tokens']} / {d['fn_tokens']}",
          f"Leaked entities: {d['leaked_entities']} of {d['gold_entities']} {d['leaked_by_category'] or ''}",
          f"Gold PHI strings surviving verbatim in output: {r['literal_phi_strings_surviving']}", "",
          "| Category | Recall |", "|---|---|"]
    L += [f"| {c} | {v:.4f} |" for c, v in d["recall_per_category"].items()]
    p = r["pseudonyms"]
    L += ["", "## Pseudonyms and re-identification", "",
          f"Multi-mention entities checked: {p['entities_checked']} ({p['entities_consistent']} consistent); "
          f"name tokens checked: {p['name_tokens_checked']} ({p['name_tokens_consistent']} consistent)",
          f"Round trip: {p['round_trip_docs_ok']}/{r['documents']} documents restored exactly",
          f"Access control: {p['access_control']}", f"Vault encryption: {p['wrong_key']}"]
    i = r["images"]
    L += ["", "## Image redaction", "",
          f"Audited pages: {i['audited_pages']} · gold PHI words: {i['gold_phi_words']} · "
          f"residual words: {i['residual_words']} · pages with residual: {i['pages_with_residual']}"]
    rk = r["risk"]
    b, a = rk["before_generalisation"], rk["after_generalisation"]
    L += ["", "## Re-identification risk", "", f"Quasi-identifiers: {', '.join(rk['quasi_identifiers'])}", "",
          "| | Raw QIs | After k-anonymisation |", "|---|---|---|",
          f"| k (min class size) | {b['k_min']} | {a['k_min']} |",
          f"| Unique records | {b['records_unique']} | {a['records_unique']} |",
          f"| Max prosecutor risk | {b['prosecutor_risk_max']} | {a['prosecutor_risk_max']} |",
          f"| Linkage attack success | {b['linkage_success_rate']:.2%} | {a['linkage_success_rate']:.2%} |",
          f"| Attacker claims / correct | {b['attacker_claims']} / {b['correct_reidentifications']} | "
          f"{a['attacker_claims']} / {a['correct_reidentifications']} |",
          "", f"Generalisation levels: {a['levels']} · suppressed records: {a['suppressed_records']} "
          f"({a['suppression_rate']:.1%})",
          f"Direct-identifier scan of de-identified notes: "
          f"{rk['direct_identifier_linkage_on_notes']['patients_with_name_ssn_or_mrn_in_output']} patients found"]
    u = r["utility"]
    L += ["", "## Utility", "", "| | Precision | Recall | F1 |", "|---|---|---|---|",
          f"| Original text | {u['before']['precision']} | {u['before']['recall']} | {u['before']['f1']} |",
          f"| De-identified text | {u['after']['precision']} | {u['after']['recall']} | {u['after']['f1']} |",
          "", f"Utility loss: {u['utility_loss_points']} F1 points",
          "", f"Leakage history (per 1,000 pages, oldest → newest): {r['leakage_history']}"]
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="deid", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def det_args(p):
        p.add_argument("--spacy-model", default="en_core_web_lg")
        p.add_argument("--clinical-model", default="obi/deid_roberta_i2b2")
        p.add_argument("--no-clinical-ner", action="store_true", help="skip the transformer model")

    sub.add_parser("keygen").set_defaults(fn=cmd_keygen)
    p = sub.add_parser("synth"); p.add_argument("--out", default="data/synthetic")
    p.add_argument("-n", type=int, default=500); p.add_argument("--seed", type=int, default=7); p.set_defaults(fn=cmd_synth)
    p = sub.add_parser("deid"); p.add_argument("--in", dest="inp", required=True); p.add_argument("--out", required=True)
    det_args(p); p.set_defaults(fn=cmd_deid)
    p = sub.add_parser("reid"); p.add_argument("--in", dest="inp", required=True); p.add_argument("--out", required=True)
    p.add_argument("--vault", required=True); p.add_argument("--user", required=True)
    p.add_argument("--authorized", default="", help="comma-separated list of authorised users")
    p.set_defaults(fn=cmd_reid)
    p = sub.add_parser("redact"); p.add_argument("--in", dest="inp", required=True); p.add_argument("--out", required=True)
    det_args(p); p.set_defaults(fn=cmd_redact)
    p = sub.add_parser("risk"); p.add_argument("--patients", required=True); p.add_argument("--out", required=True)
    p.add_argument("--k", type=int, default=5); p.add_argument("--decoy-factor", type=int, default=3)
    p.add_argument("--seed", type=int, default=7); p.set_defaults(fn=cmd_risk)
    p = sub.add_parser("evaluate"); p.add_argument("--out", default="reports")
    p.add_argument("--data", help="folder with notes.jsonl + patients.csv (default: generate synthetic)")
    p.add_argument("-n", type=int, default=500); p.add_argument("--seed", type=int, default=7)
    p.add_argument("--images", type=int, default=25, help="pages in the audited image sample")
    p.add_argument("--k", type=int, default=5); det_args(p); p.set_defaults(fn=cmd_evaluate)

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose or args.cmd == "evaluate" else logging.WARNING,
                        format="%(levelname)s %(message)s")
    logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
    args.fn(args)


if __name__ == "__main__":
    main()
