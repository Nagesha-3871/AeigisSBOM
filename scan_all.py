import os, json
from aegis_sbom.scanner import scan_folder
from aegis_sbom.metadata import extract_metadata

results = []
for i in range(1, 11):
    folder = f"testdata/real{i}"
    if not os.path.isdir(folder):
        continue
    r = scan_folder(folder)
    m = extract_metadata(folder)
    results.append({
        "model": f"real{i}",
        "files": len(r["files"]),
        "verdict": r["verdict"],
        "license": m.get("license") or "UNKNOWN",
        "formats": sorted(set(f["format"] for f in r["files"])),
        "findings_count": len(r["findings"]),
    })

# Print table
print(f"{'Model':<8} {'Verdict':<8} {'License':<25} {'Formats':<30} {'Files'}")
print("-" * 85)
for r in results:
    print(f"{r['model']:<8} {r['verdict']:<8} {r['license'][:24]:<25} {','.join(r['formats'])[:29]:<30} {r['files']}")

# Save summary
with open("scan_results.json", "w") as f:
    json.dump(results, f, indent=2)
print("\nSaved: scan_results.json")