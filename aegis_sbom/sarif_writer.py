import json


def write_sarif(scan_result, output_path):
    findings = scan_result.get("findings", [])
    rules = []
    results = []
    seen_rules = set()

    for f in findings:
        rule_id = f.get("type", "unknown")
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"AegisSBOM finding: {rule_id}"},
            })
        results.append({
            "ruleId": rule_id,
            "level": "error" if "dangerous" in rule_id else "warning",
            "message": {"text": str(f)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("file", scan_result["folder"])},
                }
            }],
        })

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AegisSBOM",
                    "version": "0.2.0",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }

    with open(output_path, "w") as f:
        json.dump(sarif, f, indent=2)
    return output_path