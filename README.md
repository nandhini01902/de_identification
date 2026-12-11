# Capstone 2: De-identification and Re-identification

This project removes protected health information (PHI) from clinical text and from scanned page images. Detected values are replaced with consistent pseudonyms, and the pseudonym mapping is stored encrypted, so an authorized user can reverse them. The project also measures how hard the output is to re-identify (k-anonymity plus a simulated linkage attack) and how much clinical information survives (key-field extraction F1 before and after).

One command (`deid evaluate`) runs the whole pipeline and scores all 10 validation metrics against their targets.

---

## 1. What each requirement maps to

| Requirement | Where it lives | How it works |
|---|---|---|
| PHI detection with Presidio, custom recognizers and a clinical NER model | `src/deid/detector.py`, `recognizers.py`, `clinical_ner.py` | Presidio `AnalyzerEngine` (spaCy NER plus built-in email, phone, SSN, URL and IP recognizers), 15 custom clinical recognizers (names after titles and labels, MRN, IDs, all date formats, ages over 89, addresses, cities, ZIP codes, facilities, OCR-tolerant email and URL patterns), and the transformer model `obi/deid_roberta_i2b2`, which was trained on the i2b2 2014 de-identification corpus. After detection come a clinical allow-list (drug names are never redacted), span merging, and in-document propagation (a name found once is redacted everywhere in that document). |
| Consistent pseudonyms with an encrypted mapping | `vault.py`, `pseudonymizer.py`, `dates.py` | Pseudonyms are derived from HMAC-SHA256 of the value, so the same entity always gets the same pseudonym, across documents and across runs. Names are mapped token by token, so "John Smith", "SMITH, John" and "Mr. Smith" share one surrogate surname. Dates are shifted by a secret offset per patient, which keeps the original format and the intervals between dates. The mapping is encrypted with Fernet (AES plus HMAC). Each output document carries a manifest that holds only offsets and opaque IDs, no PHI. Re-identification needs both the key and a user on the authorized list, and every attempt is written to the audit log. |
| Image redaction using OCR word bounding boxes | `image_redaction.py` | Tesseract returns words and their boxes. The page text is rebuilt, the same PHI detector runs on it, and every overlapping word gets an opaque box. Boxes grow into the gaps between words because Tesseract can misplace a box edge by more than 10 px. A second OCR pass checks the result. PDFs are supported through `pdf2image`. |
| Re-identification risk report | `risk.py` | Covers k-anonymity on age, gender, ZIP and admission date, using greedy generalization plus at most 5% suppression. The simulated attacker holds a voter-roll-style registry (names, DOB, gender, ZIP5) for 70% of patients plus 3× as many non-patients. The report shows risk before and after generalization, and a scan of the de-identified notes for any real name, SSN or MRN. |
| Utility check | `utility.py` | Extracts diagnoses, medications, doses and lab values from the original and the de-identified text, then compares F1 against gold labels. |
| Validation metrics | `metrics.py`, `cli.py evaluate` | Writes `reports/validation_report.md` and `.json` with PASS or FAIL for each metric. |

---

## 2. Results (my run: 2,000 synthetic patients, 100 audited page images)

| Metric | Value | Target | Result |
|---|---|---|---|
| PHI recall (overall) | 1.0000 | ≥ 0.99 | PASS |
| PHI recall (worst category, of 13) | 1.0000 | ≥ 0.99 | PASS |
| Precision | 0.9969 | ≥ 0.90 | PASS |
| F2 score | 0.9994 | ≥ 0.97 | PASS |
| Leakage rate (PHI per 1,000 pages) | 0.0 | Trending to 0 | PASS |
| Image residual rate (audited sample) | 0 of 100 pages (5,222 PHI words) | 0 | PASS |
| Pseudonym consistency | 100% (7,611 entities, 1,445 name tokens) | 100% | PASS |
| Round-trip accuracy | 2,000 of 2,000 documents exact | 100% | PASS |
| k-anonymity | k = 5 (2.5% suppressed) | k ≥ 5 | PASS |
| Linkage attack success rate | 0.00% (68.1% on raw quasi-identifiers) | ≤ 1% | PASS |
| Utility loss | 0.04 F1 points | ≤ 2 points | PASS |

**Read these numbers honestly.** They come from synthetic notes, and many of the custom rules were written with that note style in view. On real notes, recall and precision will be lower. Before you quote numbers for real data, run `deid evaluate --data <your annotated folder>` on a real annotated corpus such as n2c2/i2b2 2014 (see section 7).

---

## 3. Install (about 10 minutes)

You need Python 3.10–3.12 and Tesseract OCR.

### Step 1. Install Tesseract (needed for image redaction)

* **Windows:** download the installer from https://github.com/UB-Mannheim/tesseract/wiki and install it. During setup, tick "Add to PATH". If you didn't, add `C:\Program Files\Tesseract-OCR` to PATH yourself.
* **macOS:** `brew install tesseract`
* **Ubuntu/Debian:** `sudo apt-get install -y tesseract-ocr`

To check the install, run `tesseract --version`, which should print a version number.

### Step 2. Create a virtual environment and install the project

```bash
cd deid_capstone
python -m venv .venv
# Windows PowerShell:  .venv\Scripts\Activate.ps1
# macOS / Linux:       source .venv/bin/activate

pip install -r requirements.txt
pip install -e .                       # installs the `deid` command
python -m spacy download en_core_web_lg   # better NER (≈600 MB); en_core_web_sm also works
```

### Step 3 (recommended). Install the clinical NER model

```bash
pip install transformers torch
```

On first use, `obi/deid_roberta_i2b2` downloads from Hugging Face (about 500 MB). If it can't be loaded, the pipeline logs a warning and carries on with Presidio plus the custom recognizers. To skip it on purpose, add `--no-clinical-ner` to any command.

### Step 4. Create the vault key

```bash
deid keygen
```

Copy the printed key, then set it as an environment variable:

```bash
# macOS / Linux
export DEID_VAULT_KEY="paste-key-here"
# Windows PowerShell
$env:DEID_VAULT_KEY="paste-key-here"
```

Keep this key secret and never commit it. Anyone who has both the key and `vault.enc` can reverse every pseudonym. If the key is not set, `evaluate` makes a demo key in `reports/DEMO_vault.key`. Use that only for the demo.

---

## 4. Run everything (one command)

```bash
deid evaluate --out reports -n 2000 --images 100
```

This command does seven things:

1. Generates 2,000 synthetic patients and their discharge summaries, with gold PHI labels.
2. Detects PHI and pseudonymizes the notes, writing `reports/notes.deid.jsonl` and `reports/vault.enc`.
3. Scores recall, precision, F2 and leakage, per category.
4. Reloads the encrypted vault, re-identifies all notes as `authorized_analyst`, and checks that the result matches the originals byte for byte. It also confirms that an unauthorized user and a wrong key are both rejected.
5. Renders 100 pages as images, redacts them, and audits them pixel by pixel against the ground-truth word boxes.
6. Runs k-anonymity and the linkage attack.
7. Runs the utility check.

The command prints the scorecard and writes:

* `reports/validation_report.md` (readable report) and `validation_report.json` (all numbers)
* `reports/images/*_redacted.png` (before and after pages)
* `reports/release_k_anonymous.csv` (the k-anonymous release table)
* `reports/leakage_history.csv` (one row per run, used for the "trending to 0" check)
* `reports/vault.audit.log` (log of re-identification attempts, with no PHI in it)

The exit code is 0 only if all metrics pass, so you can use the command in CI.

Useful flags: `--spacy-model en_core_web_sm` (faster), `--no-clinical-ner`, `--k 10`, `--data <folder>` (your own data).

Instead of `deid evaluate`, you can run `bash scripts/run_all.sh` (macOS/Linux) or `.\scripts\run_all.ps1` (Windows). Those scripts also run each step one by one.

---

## 5. Use the individual commands

```bash
# Synthetic data (notes.jsonl + patients.csv)
deid synth --out data/synthetic -n 500

# De-identify a .jsonl corpus or a single .txt file
deid deid --in data/synthetic/notes.jsonl --out out/
deid deid --in my_note.txt --out out/

# Authorized re-identification (needs DEID_VAULT_KEY and a user on the authorized list)
deid reid --in out/notes.deid.jsonl --vault out/vault.enc --user alice --authorized alice,bob --out out/notes.reid.jsonl

# Redact one image, a folder of images, or a PDF
deid redact --in scan.png --out scan_redacted.png
deid redact --in scans/ --out scans_redacted/
deid redact --in record.pdf --out record_redacted.pdf     # needs: pip install pdf2image (+ poppler)

# Risk report on a patient table (needs columns: patient_id, first, last, gender, dob, admit_date, age, zip)
deid risk --patients data/synthetic/patients.csv --out out/ --k 5

# Unit tests
pytest -q
```

Python API:

```python
from deid.detector import PhiDetector
from deid.vault import PseudonymVault
from deid.pseudonymizer import Pseudonymizer

ps = Pseudonymizer(PseudonymVault("out/vault.enc", authorized_users=["alice"]), PhiDetector())
r = ps.deidentify("Mr. John Smith, MRN 4482913, seen 03/14/2024.", doc_id="n1", scope="patient-1")
print(r.text)                                    # pseudonymized text
ps.vault.save()
print(ps.reidentify(r.text, r.manifest, "alice"))  # exact original
```

---

## 6. Design decisions worth explaining in your presentation

* **Recall comes first.** The F2 score weights recall over precision. Overlapping spans from different detectors are merged as a union, and any value found once is redacted everywhere in that document.
* **Safe Harbor alignment.** Every date element except the year counts as PHI, and so do ages over 89 (they become "90+"). States are not PHI; cities and ZIP codes are.
* **Realistic surrogates instead of `[REDACTED]`.** Fake names, shifted dates and format-preserving IDs keep the text readable for downstream models, which is why utility loss is near zero. A surrogate is never allowed to equal a real name or value that appears anywhere in the corpus, because it would then point at a real person.
* **Reversal uses a manifest, not search-and-replace.** Search-and-replace can break when a pseudonym happens to appear elsewhere in the text. The manifest records exactly where each pseudonym sits, and each reversal is checked for integrity.
* **The image audit does not rely on OCR.** Checking a redacted page with OCR is circular, since OCR can miss text a human can still read. The audit instead takes the ink pixels of each true PHI word on the original page and fails the word if more than 2% of that ink still touches light background.
* **Dates are generalized before ZIP codes.** For research use, the admission year matters less than geography and age band, and the greedy search picks whichever generalization step breaks up the most small classes.

---

## 7. Use real data (n2c2 / i2b2 2014)

1. Request access at https://portal.dbmi.hms.harvard.edu (n2c2 data use agreement).
2. Convert the corpus to `notes.jsonl`, one JSON object per line:
   `{"id": "...", "patient_id": "...", "text": "...", "spans": [{"start": 0, "end": 10, "label": "PERSON"}], "key_fields": [["MEDICATION", "metformin"]]}`.
   Map the i2b2 tags to the labels in `src/deid/labels.py` (PATIENT/DOCTOR → PERSON, HOSPITAL → HOSPITAL, and so on). `key_fields` is optional; it is only used for the utility check.
3. Put `patients.csv` in the same folder if you have structured quasi-identifiers. Without it, the risk step has nothing to run on.
4. Run `deid evaluate --data path/to/folder --out reports_real`.
5. If recall is under 0.99, look at `leaked_by_category` in the JSON report. Then add patterns in `recognizers.py`, add clinical terms to `data/clinical_allowlist.txt` to fix precision, or lower `score_threshold` in `PhiDetector(...)`.

**Never put real PHI in a public repository or a public notebook.**

---

## 8. Project layout

```
deid_capstone/
├── README.md
├── requirements.txt / pyproject.toml
├── data/clinical_allowlist.txt      # terms never redacted (drug names, section headers)
├── scripts/run_all.sh, run_all.ps1
├── src/deid/
│   ├── labels.py            # PHI categories, label mapping, Span
│   ├── recognizers.py       # custom Presidio recognizers
│   ├── clinical_ner.py      # transformer NER as a Presidio recognizer
│   ├── detector.py          # combines everything + post-processing
│   ├── vault.py             # encrypted mapping, HMAC, access control, audit log
│   ├── pseudonymizer.py     # consistent surrogates + reversible manifest
│   ├── dates.py             # format-preserving per-patient date shift
│   ├── image_redaction.py   # OCR boxes → redaction, PDF support, pixel audit
│   ├── risk.py              # k-anonymity + linkage attack
│   ├── utility.py           # key-field extraction F1 before/after
│   ├── metrics.py           # recall/precision/F2/leakage/consistency
│   ├── synth.py             # synthetic notes + gold labels
│   └── cli.py               # `deid` command
├── tests/test_pipeline.py
└── sample_output/           # report + before/after images from my run
```

## 9. Troubleshooting

* **`TesseractNotFoundError`:** Tesseract isn't on PATH. On Windows you can add this line before running: `import pytesseract; pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"`.
* **`Can't find model 'en_core_web_lg'`:** run `python -m spacy download en_core_web_lg`, or pass `--spacy-model en_core_web_sm`.
* **The clinical NER model doesn't load:** check that `transformers` and `torch` are installed and that the machine can reach huggingface.co, or run with `--no-clinical-ner`.
* **`AccessDenied: Vault key is wrong`:** `DEID_VAULT_KEY` doesn't match the key that created `vault.enc`.
* **The run is slow:** `en_core_web_lg` and the transformer model take about 0.1–0.5 s per note on CPU. Use `-n 500`, the small spaCy model, or a GPU (`PhiDetector(device=0)`).
