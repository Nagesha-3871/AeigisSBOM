import json
import datetime
from aegis_sbom import __version__

def write_sbom(scan_result, meta, output_path):
    """Create a CycloneDX-style AI-SBOM JSON file."""
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + _fake_uuid(scan_result),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "tools": [{
                "name": "AegisSBOM",
                "version": __version__,
            }],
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
    """Make a deterministic-ish ID from the folder path (no extra libs)."""
    import hashlib
    h = hashlib.sha1(scan_result["folder"].encode()).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"