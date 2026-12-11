# End-to-end demo on Windows PowerShell. Run from the project root: .\scripts\run_all.ps1
$ErrorActionPreference = "Stop"
if (-not $env:DEID_VAULT_KEY) { $env:DEID_VAULT_KEY = (deid keygen 2>$null | Select-Object -First 1) }
deid synth --out data/synthetic -n 2000
deid deid  --in data/synthetic/notes.jsonl --out out/
deid reid  --in out/notes.deid.jsonl --vault out/vault.enc --user alice --authorized alice --out out/notes.reid.jsonl
deid risk  --patients data/synthetic/patients.csv --out out/
deid evaluate --out reports -n 2000 --images 100
