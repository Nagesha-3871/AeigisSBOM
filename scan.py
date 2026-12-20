#!/usr/bin/env python3
import sys
import os
from aegis_sbom.scanner import scan_folder
from aegis_sbom.metadata import extract_metadata
from aegis_sbom.sbom_writer import write_sbom

def main():
    if len(sys.argv) < 2:
        print("Usage: python scan.py <model-folder>")
        sys.exit(1)

    folder = sys.argv[1]
    if not os.path.isdir(folder):
        print(f"Error: '{folder}' is not a folder")
        sys.exit(1)

    print(f"🔍 Scanning: {folder}")
    result = scan_folder(folder)
    meta = extract_metadata(folder)

    # Print a human-readable summary
    print(f"\n📦 Files scanned: {len(result['files'])}")
    print(f"📄 License: {meta.get('license') or 'unknown'}")
    print(f"🎯 Verdict: {result['verdict']}")

    if result["findings"]:
        print("\n⚠️  Findings:")
        for f in result["findings"]:
            print(f"   - {f}")
    else:
        print("\n✅ No problems found")

    # Write the SBOM JSON
    out = os.path.join(folder, "ai-sbom.json")
    write_sbom(result, meta, out)
    print(f"\n📝 AI-SBOM written to: {out}")

    # Exit code: 1 if FAIL (so CI can block deployment)
    sys.exit(0 if result["verdict"] == "PASS" else 1)

if __name__ == "__main__":
    main()