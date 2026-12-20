#!/usr/bin/env python3
import sys
import os
from aegis_sbom.scanner import scan_folder
from aegis_sbom.metadata import extract_metadata, fetch_hf_license
from aegis_sbom.sbom_writer import write_sbom
from aegis_sbom.sarif_writer import write_sarif


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    online = "--online" in sys.argv

    if not args:
        print("Usage: python scan.py <model-folder> [--online]")
        sys.exit(1)

    folder = args[0]
    if not os.path.isdir(folder):
        print(f"Error: '{folder}' is not a folder")
        sys.exit(1)

    print(f"🔍 Scanning: {folder}")
    result = scan_folder(folder)
    meta = extract_metadata(folder)

    # If license unknown and --online, fetch from HF API
    if online and not meta.get("license"):
        repo_id = os.path.basename(os.path.abspath(folder))
        print(f"🌐 Fetching license from Hugging Face API for '{repo_id}'...")
        hf_license = fetch_hf_license(repo_id)
        if hf_license:
            meta["license"] = hf_license
            print(f"   found: {hf_license}")
        else:
            print("   not found (model may not be public on HF)")

    print(f"\n📦 Files scanned: {len(result['files'])}")
    print(f"📄 License: {meta.get('license') or 'unknown'}")
    print(f"🎯 Verdict: {result['verdict']}")

    if result["findings"]:
        print("\n⚠️  Findings:")
        for f in result["findings"]:
            print(f"   - {f}")
    else:
        print("\n✅ No problems found")

    out = os.path.join(folder, "ai-sbom.json")
    write_sbom(result, meta, out)
    print(f"\n📝 AI-SBOM written to: {out}")

    sarif_out = os.path.join(folder, "ai-sbom.sarif")
    write_sarif(result, sarif_out)
    print(f"📝 SARIF written to: {sarif_out}")

    sys.exit(0 if result["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    main()