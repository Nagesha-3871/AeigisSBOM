import os
import json


def extract_metadata(folder):
    meta = {"license": None, "model_card": None, "files_count": 0}

    # 1. LICENSE file
    for name in os.listdir(folder):
        if name.upper().startswith("LICENSE"):
            try:
                with open(os.path.join(folder, name), "r", errors="ignore") as f:
                    meta["license"] = f.readline().strip() or "see LICENSE file"
            except Exception:
                meta["license"] = "unreadable"
            break

    # 2. config.json
    if not meta["license"]:
        cfg = os.path.join(folder, "config.json")
        if os.path.exists(cfg):
            try:
                with open(cfg) as f:
                    data = json.load(f)
                meta["license"] = data.get("license")
            except Exception:
                pass

    # 3. model card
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

    # model card text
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

def fetch_hf_license(repo_id, timeout=5):
    """Fetch license from Hugging Face API. Free, no auth for public models."""
    import urllib.request
    try:
        url = f"https://huggingface.co/api/models/{repo_id}"
        with urllib.request.urlopen(url, timeout=timeout) as r:
            data = json.loads(r.read())
        license_val = data.get("cardData", {}).get("license") or data.get("license")
        if license_val:
            # Clean markdown noise
            license_val = str(license_val).strip().strip("*").strip()
            if "More Information Needed" in license_val or not license_val:
                return None
        return license_val
    except Exception:
        return None