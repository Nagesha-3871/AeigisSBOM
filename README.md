# AegisSBOM v0.2

Free, offline AI supply chain scanner. Detects dangerous pickle code
**without executing it**, and emits a CycloneDX AI-SBOM.
Works in CI — drops into GitHub Actions as a deployment gate.

## The problem

Companies pull open-weights models, LoRA adapters, and datasets from
public hubs with zero verification. A pickle file can run arbitrary code
the moment it's loaded — a classic supply chain attack.

Software has SBOMs. AI has nothing.

## What it does

- Reads pickle **opcodes** without running them (static analysis)
- Handles raw pickle AND PyTorch zip-based `.bin` files
- Flags dangerous calls: `os.system` / `nt.system` / `posix.system`,
  `eval`, `exec`, `subprocess`, `__import__`
- Extracts license + model card metadata
- Outputs a **CycloneDX 1.6 AI-SBOM** JSON file
- Emits **SARIF** for GitHub PR annotations
- Runs offline, no GPU, no cloud — works on 4GB RAM
- Exit code `1` on FAIL — CI can block deployment

## Install

```bash
pip install safetensors
Usage
bash
python scan.py <model-folder>
Example:

bash
python scan.py ./testdata/good_model
python scan.py ./testdata/bad_model
Output
Clean model
text
🎯 Verdict: PASS
✅ No problems found
📝 AI-SBOM written to: ./testdata/good_model/ai-sbom.json
Malicious model
text
🎯 Verdict: FAIL
⚠️  Findings:
   - {'type': 'dangerous_pickle_call', 'call': 'nt.system', ...}
📝 AI-SBOM written to: ./testdata/bad_model/ai-sbom.json
The generated ai-sbom.json follows CycloneDX 1.6 — usable by other
supply chain tools. A SARIF file (ai-sbom.sarif) is also written for
GitHub code-scanning integration.

GitHub Action (CI gate)
Add this to .github/workflows/aegis-sbom.yml:

yaml
name: AegisSBOM Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install safetensors
      - run: python scan.py ./your-model-folder
If the scan FAILs, the workflow fails — the model cannot be deployed.

```

Project structure
text
aegis-sbom/
├── aegis_sbom/
│   ├── __init__.py
│   ├── scanner.py       # pickle opcode scan + format detect
│   ├── metadata.py      # license, model card, hashes
│   ├── sbom_writer.py   # CycloneDX JSON output
│   └── sarif_writer.py  # SARIF output for GitHub
├── .github/workflows/
│   └── aegis-sbom.yml   # CI gate
├── testdata/
│   ├── good_model/      # clean test model
│   └── bad_model/       # crafted malicious pickle
├── scan.py              # CLI entry point
├── scan_all.py          # batch scan helper
├── requirements.txt
└── README.md
Real-world scan results (9 Hugging Face models)
Metric	Count
Models scanned	9
PASS	9
FAIL	0
Used pickle format (.bin)	8
Used safetensors	1
Missing license file	9
Malicious opcodes found	0
Findings:

8 of 9 real models ship in pickle format — the format that executes
code on load. None had malicious code, but pickle is where an attack
can hide.

All 9 had no LICENSE file — license metadata is missing from the
default HF download. That's a compliance gap.

safetensors is the safe alternative — and it's not the default.

Changelog
v0.2 — Added SARIF output + GitHub Action CI gate.

v0.1.1 — Fixed false positive: PyTorch .bin files are zip archives
containing pickle, not raw pickle. Scanner now unzips in memory and
scans the inner data.pkl.

v0.1 — Initial prototype: static pickle opcode scanner + CycloneDX
AI-SBOM output.

Exit codes
0 = PASS (safe to deploy)

1 = FAIL (block deployment in CI)

Roadmap
□ Hugging Face API license lookup
□ Sigstore / cosign signing of the SBOM
□ Dynamic sandbox analysis (opt-in)
□ Weight anomaly detection (NaN/Inf, sparsity)
□ Hugging Face + S3 + registry integrations
License
MIT

Disclaimer
Static pickle scanning catches known dangerous opcodes but is not a
complete guarantee. Always combine with other security controls.
