```markdown
# AegisSBOM v0.1

Free, offline AI supply chain scanner. Detects dangerous pickle code 
**without executing it**, and emits a CycloneDX AI-SBOM.

## The problem

Companies download open-weights models, LoRA adapters, and datasets from 
public hubs with zero verification. A pickle file can run arbitrary code 
the moment it's loaded — a classic supply chain attack.

## What it does

- Reads pickle **opcodes** without running them (static analysis)
- Flags dangerous calls: `os.system`, `eval`, `exec`, `subprocess`
- Extracts license + model card metadata
- Outputs a **CycloneDX 1.6 AI-SBOM** JSON file
- Works on large models with small RAM (reads headers only)
- Runs offline, no GPU, no cloud

## Install

```bash
pip install safetensors
```

## Usage

```bash
python scan.py <model-folder>
```

Example:

```bash
python scan.py ./testdata/good_model
python scan.py ./testdata/bad_model
```

## Output

### Clean model
```
🎯 Verdict: PASS
✅ No problems found
📝 AI-SBOM written to: ./testdata/good_model/ai-sbom.json
```

### Malicious model
```
🎯 Verdict: FAIL
⚠️  Findings:
   - {'type': 'dangerous_pickle_call', 'call': 'os.system', 'position': ...}
📝 AI-SBOM written to: ./testdata/bad_model/ai-sbom.json
```

The generated `ai-sbom.json` follows the **CycloneDX 1.6** format — 
usable by other supply chain tools.

## Project structure

```
aegis-sbom/
├── aegis_sbom/
│   ├── __init__.py
│   ├── scanner.py       # pickle opcode scan + format detect
│   ├── metadata.py      # license, model card, hashes
│   └── sbom_writer.py   # CycloneDX JSON output
├── testdata/
│   ├── good_model/      # clean test model
│   └── bad_model/       # crafted malicious pickle
├── scan.py              # CLI entry point
├── requirements.txt
└── README.md
```

## Exit codes

- `0` = PASS (safe to deploy)
- `1` = FAIL (block deployment in CI)

## Roadmap

- [ ] Dynamic sandbox analysis (opt-in)
- [ ] Weight anomaly detection
- [ ] Sigstore / cosign signing of SBOM
- [ ] GitHub Action for CI gates
- [ ] Hugging Face + S3 + registry integrations

## License

MIT

## Disclaimer

This is a v0.1 prototype. Static pickle scanning catches known dangerous 
opcodes but is not a complete guarantee. Always combine with other 
security controls.
```
