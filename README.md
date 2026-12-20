```markdown
# AegisSBOM v0.3

![AegisSBOM Scan](https://github.com/Nagesha-3871/AeigisSBOM/actions/workflows/aegis-sbom.yml/badge.svg)

Free, offline AI supply chain scanner. Detects dangerous pickle code
**without executing it**, and emits a CycloneDX AI-SBOM.
Works in CI as a deployment gate.


## The problem

A pickle file can run arbitrary code the moment it's loaded.
Companies download models from public hubs with zero verification.
Software has SBOMs. AI has nothing.

## What it does

- Reads pickle opcodes **without running them**
- Handles raw pickle + PyTorch zip-based `.bin` files
- Flags `os.system`, `eval`, `exec`, `subprocess`, `__import__`
- Extracts license + model card
- Outputs CycloneDX 1.6 AI-SBOM + SARIF
- Runs offline, no GPU, 4GB RAM
- Exit code 1 on FAIL → CI blocks deployment

## Install

```bash
pip install safetensors
```

## Usage

```bash
python scan.py <model-folder>
```

Or single-file:

```bash
python aegis_single.py <model-folder>
```

Run everything at once:

```bash
python main.py
```

## Output

Clean model → `Verdict: PASS` + `ai-sbom.json` + `ai-sbom.sarif`

Malicious model → `Verdict: FAIL` + finding `nt.system`

## CI gate

Add `.github/workflows/aegis-sbom.yml` to your repo. Every push scans
your models. FAIL → workflow fails → model can't deploy.

## Real results (9 Hugging Face models)

| Metric | Count |
|--------|-------|
| PASS | 9 |
| FAIL | 0 |
| Pickle format (.bin) | 8 |
| Missing license | 9 |
| Malicious code | 0 |

**Finding:** 8/9 real models ship in pickle — the format that executes
code on load. `safetensors` is the safe alternative, not the default.

## Project structure

```
aegis_sbom/
  scanner.py       - pickle scan + format detect
  metadata.py      - license + model card
  sbom_writer.py   - CycloneDX output
  sarif_writer.py  - SARIF output
.github/workflows/
  aegis-sbom.yml   - CI gate
testdata/
  good_model/      - clean model
  bad_model/       - malicious pickle
scan.py            - CLI
aegis_single.py    - single-file version
main.py            - full test runner
```

## Changelog

- **v0.3** — `main.py` full runner + SARIF to GitHub Security tab
- **v0.2** — SARIF output + GitHub Action CI gate
- **v0.1.1** — Fixed zip `.bin` false positive
- **v0.1** — Initial prototype

## Exit codes

- `0` = PASS
- `1` = FAIL

## Roadmap

- HF API license lookup
- Sigstore signing
- Dynamic sandbox
- Weight anomaly detection

## License

MIT
```

