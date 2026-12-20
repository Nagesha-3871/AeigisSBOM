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