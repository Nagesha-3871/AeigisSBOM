#!/usr/bin/env python3
"""
AegisSBOM - Single-file version
Free, offline AI supply chain scanner.
Reads pickle opcodes WITHOUT executing them. Emits CycloneDX AI-SBOM + SARIF.
Usage: python aegis_single.py <model-folder>
"""
import os
import sys
import json
import hashlib
import zipfile
import io
import pickletools
import datetime

VERSION = "0.2.0"

DANGEROUS_CALLABLES = {
    "os.system", "os.popen", "os.exec", "os.execv", "os.execve",
    "subprocess.Popen", "subprocess.call", "subprocess.run",
    "eval", "exec", "compile", "__import__",
    "builtins.eval", "builtins.exec", "builtins.__import__",
    "posix.system", "nt.system",
}


def detect_format(filepath):
    ext = os.path.splitext(filepath)[1].lower()
    if ext == ".safetensors":
        return "safetensors"
    if ext in (".pt", ".pth", ".bin", ".ckpt", ".pickle", ".pkl"):
        return "pickle"
    if ext == ".gguf":
        return "gguf"
    if ext == ".onnx":
        return "onnx"
    try:
        with open(filepath, "rb") as f:
            head = f.read(16)
        if head.startswith(b"PK"):
            return "zip/pytorch"
        if b"\x80" in head[:2]:
            return "pickle"
    except Exception:
        pass
    return "unknown"


def scan_pickle(filepath):
    findings = []
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        if data[:2] == b"PK":
            return _scan_pytorch_zip(data, filepath)
        return _scan_pickle_bytes(data, filepath)
    except Exception as e:
        findings.append({"type": "pickle_parse_error", "detail": str(e)})
    return findings


def _scan_pytorch_zip(data, filepath):
    findings = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        for name in z.namelist():
            if name.endswith(".pkl"):
                inner = z.read(name)
                findings.extend(_scan_pickle_bytes(inner, f"{filepath}::{name}"))
    except Exception as e:
        findings.append({"type": "zip_parse_error", "detail": str(e)})
    return findings


def _scan_pickle_bytes(data, label):
    findings = []
    strings = []
    for opcode, arg, pos in pickletools.genops(data):
        if isinstance(arg, str):
            strings.append(arg)
        if opcode.name == "STACK_GLOBAL":
            mod = strings[-2] if len(strings) >= 2 else ""
            name = strings[-1] if len(strings) >= 1 else ""
            full = f"{mod}.{name}"
            if any(bad in full for bad in DANGEROUS_CALLABLES):
                findings.append({
                    "type": "dangerous_pickle_call",
                    "call": full,
                    "position": pos,
                    "file": label,
                })
        if opcode.name == "GLOBAL" and isinstance(arg, str):
            if any(bad in arg for bad in DANGEROUS_CALLABLES):
                findings.append({
                    "type": "dangerous_pickle_call",
                    "call": arg,
                    "position": pos,
                    "file": label,
                })
    return findings


def scan_safetensors(filepath):
    findings = []
    try:
        with open(filepath, "rb") as f:
            header_len = int.from_bytes(f.read(8), "little")
            if header_len > 100_000_000:
                findings.append({
                    "type": "safetensors_header_too_big",
                    "size": header_len,
                })
    except Exception as e:
        findings.append({"type": "safetensors_parse_error", "detail": str(e)})
    return findings


def sha256_file(filepath, chunk_size=1024 * 1024):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_folder(folder):
    result = {
        "folder": folder,
        "files": [],
        "findings": [],
        "verdict": "PASS",
    }
    IGNORE = {"ai-sbom.json", "ai-sbom.sarif"}
    for root, _, files in os.walk(folder):
        for name in files:
            if name in IGNORE:
                continue
            path = os.path.join(root, name)
            fmt = detect_format(path)
            entry = {
                "file": os.path.relpath(path, folder),
                "format": fmt,
                "sha256": sha256_file(path),
                "size_bytes": os.path.getsize(path),
                "findings": [],
            }
            if fmt == "pickle":
                entry["findings"] = scan_pickle(path)
            elif fmt == "safetensors":
                entry["findings"] = scan_safetensors(path)
            result["files"].append(entry)
            result["findings"].extend(entry["findings"])

    if result["findings"]:
        result["verdict"] = "FAIL"
    return result


def extract_metadata(folder):
    meta = {"license": None, "model_card": None, "files_count": 0}
    for name in os.listdir(folder):
        if name.upper().startswith("LICENSE"):
            try:
                with open(os.path.join(folder, name), "r", errors="ignore") as f:
                    meta["license"] = f.readline().strip() or "see LICENSE file"
            except Exception:
                meta["license"] = "unreadable"
            break
    if not meta["license"]:
        cfg = os.path.join(folder, "config.json")
        if os.path.exists(cfg):
            try:
                with open(cfg) as f:
                    data = json.load(f)
                meta["license"] = data.get("license")
            except Exception:
                pass
    if not meta["license"]:
        for name in ("README.md", "model_card.md"):
            path = os.path.join(folder, name)
            if os.path.exists(path):
                try:
                    with open(path, "r", errors="ignore") as f:
                        text = f.read(5000)
                    for line in text.splitlines():
                        if "license" in line.lower() and ":" in line:
                            meta["license"] = line.split(":", 1)[1].strip()
                            break
                except Exception:
                    pass
                break
    for name in ("README.md", "model_card.md", "card.md"):
        path = os.path.join(folder, name)
        if os.path.exists(path):
            try:
                with open(path, "r", errors="ignore") as f:
                    meta["model_card"] = f.read(2000)
            except Exception:
                pass
            break
    meta["files_count"] = sum(len(files) for _, _, files in os.walk(folder))
    return meta


def write_sbom(scan_result, meta, output_path):
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + _fake_uuid(scan_result),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tools": [{"name": "AegisSBOM", "version": VERSION}],
            "component": {
                "type": "machine-learning-model",
                "name": scan_result["folder"],
                "properties": [
                    {"name": "ai:license", "value": meta.get("license") or "unknown"},
                    {"name": "ai:verdict", "value": scan_result["verdict"]},
                ],
            },
        },
        "components": [
            {
                "type": "file",
                "name": f["file"],
                "hashes": [{"alg": "SHA-256", "content": f["sha256"]}],
                "properties": [
                    {"name": "ai:format", "value": f["format"]},
                    {"name": "ai:size_bytes", "value": str(f["size_bytes"])},
                ],
            }
            for f in scan_result["files"]
        ],
        "vulnerabilities": scan_result["findings"],
    }
    with open(output_path, "w") as f:
        json.dump(sbom, f, indent=2)
    return output_path


def _fake_uuid(scan_result):
    h = hashlib.sha1(scan_result["folder"].encode()).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def write_sarif(scan_result, output_path):
    findings = scan_result.get("findings", [])
    rules, results, seen = [], [], set()
    for f in findings:
        rid = f.get("type", "unknown")
        if rid not in seen:
            seen.add(rid)
            rules.append({
                "id": rid, "name": rid,
                "shortDescription": {"text": f"AegisSBOM finding: {rid}"},
            })
        results.append({
            "ruleId": rid,
            "level": "error" if "dangerous" in rid else "warning",
            "message": {"text": str(f)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.get("file", scan_result["folder"])},
            }}],
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {
            "name": "AegisSBOM", "version": VERSION, "rules": rules,
        }}, "results": results}],
    }
    with open(output_path, "w") as f:
        json.dump(sarif, f, indent=2)
    return output_path


def main():
    if len(sys.argv) < 2:
        print("Usage: python aegis_single.py <model-folder>")
        sys.exit(1)
    folder = sys.argv[1]
    if not os.path.isdir(folder):
        print(f"Error: '{folder}' is not a folder")
        sys.exit(1)

    print(f"Scanning: {folder}")
    result = scan_folder(folder)
    meta = extract_metadata(folder)

    print(f"\nFiles scanned: {len(result['files'])}")
    print(f"License: {meta.get('license') or 'unknown'}")
    print(f"Verdict: {result['verdict']}")

    if result["findings"]:
        print("\nFindings:")
        for f in result["findings"]:
            print(f"   - {f}")
    else:
        print("\nNo problems found")

    sbom_out = os.path.join(folder, "ai-sbom.json")
    sarif_out = os.path.join(folder, "ai-sbom.sarif")
    write_sbom(result, meta, sbom_out)
    write_sarif(result, sarif_out)
    print(f"\nAI-SBOM written to: {sbom_out}")
    print(f"SARIF written to: {sarif_out}")

    sys.exit(0 if result["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()