#!/usr/bin/env bash
# End-to-end demo on macOS / Linux. Run from the project root: bash scripts/run_all.sh
set -e
export DEID_VAULT_KEY="${DEID_VAULT_KEY:-$(deid keygen 2>/dev/null)}"
deid synth --out data/synthetic -n 2000
deid deid  --in data/synthetic/notes.jsonl --out out/
deid reid  --in out/notes.deid.jsonl --vault out/vault.enc --user alice --authorized alice --out out/notes.reid.jsonl
deid risk  --patients data/synthetic/patients.csv --out out/
deid evaluate --out reports -n 2000 --images 100
