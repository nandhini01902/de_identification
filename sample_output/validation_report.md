# De-identification validation report

Run: 2026-12-11T10:28:19+00:00 · documents: 2000 · sources: presidio+spacy, custom-recognizers · runtime: 330.4 s

## Scorecard

| Metric | Value | Target | Result |
|---|---|---|---|
| PHI recall (overall) | 1.0000 | ≥ 0.99 | PASS |
| PHI recall (worst category) | 1.0000 | ≥ 0.99 | PASS |
| Precision | 0.9969 | ≥ 0.90 | PASS |
| F2 score | 0.9994 | ≥ 0.97 | PASS |
| Leakage rate (PHI per 1,000 pages) | 0.0000 | Trending to 0 | PASS |
| Image residual rate (audited sample) | 0.0000 | 0 | PASS |
| Pseudonym consistency | 1.0000 | 100% | PASS |
| Round-trip accuracy | 1.0000 | 100% | PASS |
| k-anonymity (min class size) | 5 | k ≥ 5 | PASS |
| Linkage attack success rate | 0.0000 | ≤ 1% | PASS |
| Utility loss (key-field F1 points) | 0.0400 | ≤ 2 points | PASS |

## Detection

Token-level TP/FP/FN: 150624 / 462 / 0
Leaked entities: 0 of 61266 
Gold PHI strings surviving verbatim in output: 15

| Category | Recall |
|---|---|
| ADDRESS | 1.0000 |
| AGE | 1.0000 |
| DATE | 1.0000 |
| EMAIL | 1.0000 |
| HOSPITAL | 1.0000 |
| ID | 1.0000 |
| LOCATION | 1.0000 |
| MRN | 1.0000 |
| PERSON | 1.0000 |
| PHONE | 1.0000 |
| SSN | 1.0000 |
| URL | 1.0000 |
| ZIP | 1.0000 |

## Pseudonyms and re-identification

Multi-mention entities checked: 7611 (7611 consistent); name tokens checked: 1445 (1445 consistent)
Round trip: 2000/2000 documents restored exactly
Access control: OK - unauthorised user denied and logged
Vault encryption: OK - wrong key cannot open vault

## Image redaction

Audited pages: 100 · gold PHI words: 5222 · residual words: 0 · pages with residual: 0

## Re-identification risk

Quasi-identifiers: age, gender, zip, admission date

| | Raw QIs | After k-anonymisation |
|---|---|---|
| k (min class size) | 1 | 5 |
| Unique records | 2000 | 0 |
| Max prosecutor risk | 1.0 | 0.2 |
| Linkage attack success | 68.10% | 0.00% |
| Attacker claims / correct | 1383 / 1362 | 0 / 0 |

Generalisation levels: {'age': 2, 'zip': 1, 'date': 3, 'gender': 1} · suppressed records: 50 (2.5%)
Direct-identifier scan of de-identified notes: 0 patients found

## Utility

| | Precision | Recall | F1 |
|---|---|---|---|
| Original text | 1.0 | 1.0 | 1.0 |
| De-identified text | 0.9996 | 0.9996 | 0.9996 |

Utility loss: 0.04 F1 points

Leakage history (per 1,000 pages, oldest → newest): [0.0]
