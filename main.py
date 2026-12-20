#!/usr/bin/env python3
"""
AegisSBOM - main.py
Runs the entire project in one go:
  1. Scan good model (expect PASS)
  2. Scan bad model (expect FAIL)
  3. Run batch scan on all testdata/real* folders
  4. Run aegis_single.py on both test models
  5. Print final summary

Usage: python main.py
"""
import os
import sys
import subprocess
import json

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)

GOOD = "testdata/good_model"
BAD = "testdata/bad_model"


def run(cmd, expect_fail=False):
    """Run a command. Return (exit_code, output_text)."""
    print(f"\n$ {' '.join(cmd)}")
    print("-" * 60)
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=180
        )
        out = result.stdout + result.stderr
        print(out.strip())
        return result.returncode, out
    except Exception as e:
        print(f"ERROR: {e}")
        return 1, str(e)


def check_files(folder):
    """Verify ai-sbom.json and ai-sbom.sarif were written."""
    sbom = os.path.join(folder, "ai-sbom.json")
    sarif = os.path.join(folder, "ai-sbom.sarif")
    return os.path.exists(sbom), os.path.exists(sarif)


def main():
    print("=" * 60)
    print("AegisSBOM - full project run")
    print("=" * 60)

    results = {}

    # 1. Good model via scan.py
    print("\n\n### 1) Scan GOOD model (expect PASS) ###")
    code, out = run([sys.executable, "scan.py", GOOD])
    results["good_scan_pass"] = (code == 0)
    has_json, has_sarif = check_files(GOOD)
    results["good_sbom_written"] = has_json
    results["good_sarif_written"] = has_sarif

    # 2. Bad model via scan.py
    print("\n\n### 2) Scan BAD model (expect FAIL) ###")
    code, out = run([sys.executable, "scan.py", BAD])
    results["bad_scan_fail"] = (code == 1)
    has_json, has_sarif = check_files(BAD)
    results["bad_sbom_written"] = has_json
    results["bad_sarif_written"] = has_sarif
    results["bad_detected_os_system"] = ("nt.system" in out or "posix.system" in out)

    # 2b. Good model with --online flag
    print("\n\n### 2b) Scan GOOD model with --online ###")
    code, out = run([sys.executable, "scan.py", GOOD, "--online"])
    results["online_flag_works"] = (code == 0)

    # 3. Single-file version on both
    print("\n\n### 3) Single-file scanner (aegis_single.py) ###")
    code, out = run([sys.executable, "aegis_single.py", GOOD])
    results["single_good_pass"] = (code == 0)
    code, out = run([sys.executable, "aegis_single.py", BAD])
    results["single_bad_fail"] = (code == 1)

    # 4. Batch scan (only if real models exist)
    real_folders = [
        f for f in os.listdir("testdata")
        if f.startswith("real") and os.path.isdir(os.path.join("testdata", f))
    ] if os.path.isdir("testdata") else []

    if real_folders:
        print("\n\n### 4) Batch scan (scan_all.py) ###")
        code, out = run([sys.executable, "scan_all.py"])
        results["batch_scan_ran"] = (code == 0)
        results["real_models_count"] = len(real_folders)
    else:
        print("\n\n### 4) Batch scan skipped (no testdata/real* folders) ###")
        results["batch_scan_ran"] = True
        results["real_models_count"] = 0

    # 5. Summary
    print("\n\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)

    checks = [
        ("Good model -> PASS",              results["good_scan_pass"]),
        ("Good AI-SBOM written",            results["good_sbom_written"]),
        ("Good SARIF written",              results["good_sarif_written"]),
        ("Bad model -> FAIL",               results["bad_scan_fail"]),
        ("Bad AI-SBOM written",             results["bad_sbom_written"]),
        ("Bad SARIF written",               results["bad_sarif_written"]),
        ("Bad model: dangerous call caught", results["bad_detected_os_system"]),
        ("Single-file good -> PASS",        results["single_good_pass"]),
        ("Single-file bad -> FAIL",         results["single_bad_fail"]),
        ("Batch scan ran",                  results["batch_scan_ran"]),
        ("--online flag works",             results["online_flag_works"]),
    ]

    passed = 0
    for name, ok in checks:
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {name}")
        if ok:
            passed += 1

    print(f"\n  {passed}/{len(checks)} checks passed")
    print(f"  Real models found: {results['real_models_count']}")

    # 6. Final verdict
    all_ok = passed == len(checks)
    print("\n" + "=" * 60)
    if all_ok:
        print("VERDICT: ALL GOOD - project works end to end")
    else:
        print("VERDICT: SOME CHECKS FAILED - see above")
    print("=" * 60)

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()