import os
import json

def extract_metadata(folder):
    """Pull license, model card, and basic info from a model folder."""
    meta = {
        "license": None,
        "model_card": None,
        "files_count": 0,
    }

    # Look for a LICENSE file
    for name in os.listdir(folder):
        if name.upper().startswith("LICENSE"):
            try:
                with open(os.path.join(folder, name), "r", errors="ignore") as f:
                    first_line = f.readline().strip()
                meta["license"] = first_line or "see LICENSE file"
            except Exception:
                meta["license"] = "unreadable"
            break

    # Look for a model card / README
    for name in ("README.md", "model_card.md", "card.md"):
        path = os.path.join(folder, name)
        if os.path.exists(path):
            try:
                with open(path, "r", errors="ignore") as f:
                    meta["model_card"] = f.read(2000)  # first 2KB only
            except Exception:
                pass
            break

    meta["files_count"] = sum(
        len(files) for _, _, files in os.walk(folder)
    )
    return meta