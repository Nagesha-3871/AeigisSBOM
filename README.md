AegisSBOM v0.3
==============
![AegisSBOM Scan](https://github.com/Nagesha-3871/AeigisSBOM/actions/workflows/aegis-sbom.yml/badge.svg)

v0.3   - Full test runner (main.py) + SARIF upload to GitHub Security tab.

Free, offline AI supply chain scanner. Detects dangerous pickle code
without executing it, and emits a CycloneDX AI-SBOM.
Works in CI - drops into GitHub Actions as a deployment gate.

GitHub: https://github.com/Nagesha-3871/AeigisSBOM


THE PROBLEM
-----------

Companies pull open-weights models, LoRA adapters, and datasets from
public hubs with zero verification. A pickle file can run arbitrary code
the moment it's loaded - a classic supply chain attack.

Software has SBOMs. AI has nothing.


WHAT IT DOES
------------

- Reads pickle opcodes without running them (static analysis)
- Handles raw pickle AND PyTorch zip-based .bin files
- Flags dangerous calls: os.system / nt.system / posix.system,
  eval, exec, subprocess, __import__
- Extracts license + model card metadata
- Outputs a CycloneDX 1.6 AI-SBOM JSON file
- Emits SARIF for GitHub PR annotations
- Runs offline, no GPU, no cloud - works on 4GB RAM
- Exit code 1 on FAIL - CI can block deployment


INSTALL
-------

pip install safetensors


USAGE
-----

python scan.py <model-folder>

Or the single-file version (no folder setup needed):

python aegis_single.py <model-folder>

Example:

python scan.py ./testdata/good_model
python scan.py ./testdata/bad_model


OUTPUT
------

Clean model:
  Verdict: PASS
  No problems found
  AI-SBOM written to: ./testdata/good_model/ai-sbom.json
  SARIF written to: ./testdata/good_model/ai-sbom.sarif

Malicious model:
  Verdict: FAIL
  Findings:
    dangerous_pickle_call: nt.system
  AI-SBOM written to: ./testdata/bad_model/ai-sbom.json
  SARIF written to: ./testdata/bad_model/ai-sbom.sarif


GITHUB ACTION (CI GATE)
-----------------------

Add this to .github/workflows/aegis-sbom.yml:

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

If the scan FAILs, the workflow fails - the model cannot be deployed.

CI status badge (add to README.md):

![AegisSBOM Scan](https://github.com/Nagesha-3871/AeigisSBOM/actions/workflows/aegis-sbom.yml/badge.svg)


PROJECT STRUCTURE
-----------------

aegis-sbom/
  aegis_sbom/
    __init__.py
    scanner.py       - pickle opcode scan + format detect
    metadata.py      - license, model card, hashes
    sbom_writer.py   - CycloneDX JSON output
    sarif_writer.py  - SARIF output for GitHub
  .github/workflows/
    aegis-sbom.yml   - CI gate
  testdata/
    good_model/      - clean test model
    bad_model/       - crafted malicious pickle
  aegis_single.py    - single-file runnable version
  scan.py            - CLI entry point
  scan_all.py        - batch scan helper
  download_models.py - download 10 real HF models
  requirements.txt
  README.md
  README.txt


REAL-WORLD SCAN RESULTS (9 Hugging Face models)
------------------------------------------------

Models scanned:             9
PASS:                       9
FAIL:                       0
Used pickle format (.bin):  8
Used safetensors:           1
Missing license file:       9
Malicious opcodes found:    0

Findings:
- 8 of 9 real models ship in pickle format - the format that executes
  code on load. None had malicious code, but pickle is where an attack
  can hide.
- All 9 had no LICENSE file - license metadata is missing from the
  default HF download. That's a compliance gap.
- safetensors is the safe alternative - and it's not the default.


VERIFICATION
------------

- Crafted attack (evil.pkl) -> FAIL with nt.system (caught)
- Clean model (good_model) -> PASS
- CI gate: green on good_model, red on bad_model
- False positive fixed (v0.1.1): zip-based PyTorch .bin parsing


CHANGELOG
---------

v0.2   - SARIF output + GitHub Action CI gate.
v0.1.1 - Fixed false positive: PyTorch .bin files are zip archives
         containing pickle, not raw pickle.
v0.1   - Initial prototype: static pickle opcode scanner + CycloneDX
         AI-SBOM output.


EXIT CODES
----------

0 = PASS (safe to deploy)
1 = FAIL (block deployment in CI)


ROADMAP
-------

- Hugging Face API license lookup
- Upload SARIF to GitHub Security tab (inline PR annotations)
- Sigstore / cosign signing of the SBOM
- Dynamic sandbox analysis (opt-in)
- Weight anomaly detection (NaN/Inf, sparsity)
- Hugging Face + S3 + registry integrations


LICENSE
-------

MIT


DISCLAIMER
----------

Static pickle scanning catches known dangerous opcodes but is not a
complete guarantee. Always combine with other security controls.