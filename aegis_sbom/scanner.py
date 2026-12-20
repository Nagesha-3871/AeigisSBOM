import os
import pickletools
import hashlib
import zipfile
import io

# These are dangerous things a pickle file should NEVER call
DANGEROUS_CALLABLES = {
    "os.system", "os.popen", "os.exec", "os.execv", "os.execve",
    "subprocess.Popen", "subprocess.call", "subprocess.run",
    "eval", "exec", "compile", "__import__",
    "builtins.eval", "builtins.exec", "builtins.__import__",
    "posix.system", "nt.system",
}

def detect_format(filepath):
    """Guess what kind of file this is by its extension + first bytes."""
    ext = os.path.splitext(filepath)[1].lower()
    if ext == ".safetensors":
        return "safetensors"
    if ext in (".pt", ".pth", ".bin", ".ckpt", ".pickle", ".pkl"):
        return "pickle"
    if ext == ".gguf":
        return "gguf"
    if ext == ".onnx":
        return "onnx"
    # Unknown extension: peek at first bytes
    try:
        with open(filepath, "rb") as f:
            head = f.read(16)
        if head.startswith(b"PK"):
            return "zip/pytorch"   # PyTorch .bin files are zip archives
        if b"\x80" in head[:2]:
            return "pickle"
    except Exception:
        pass
    return "unknown"


def scan_pickle(filepath):
    """
    Read the pickle file's INSTRUCTIONS without running it.
    Handles both raw pickle and PyTorch zip-based .bin files.
    """
    findings = []
    try:
        with open(filepath, "rb") as f:
            data = f.read()

        # PyTorch .bin files are zip archives — scan the pickle INSIDE
        if data[:2] == b"PK":
            return _scan_pytorch_zip(data, filepath)

        # Raw pickle file
        return _scan_pickle_bytes(data, filepath)

    except Exception as e:
        findings.append({"type": "pickle_parse_error", "detail": str(e)})
    return findings


def _scan_pytorch_zip(data, filepath):
    """PyTorch zip .bin: find the inner data.pkl and scan it."""
    findings = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        for name in z.namelist():
            # The pickle inside a PyTorch archive is usually data.pkl
            if name.endswith(".pkl"):
                inner = z.read(name)
                findings.extend(
                    _scan_pickle_bytes(inner, f"{filepath}::{name}")
                )
    except Exception as e:
        findings.append({"type": "zip_parse_error", "detail": str(e)})
    return findings


def _scan_pickle_bytes(data, label):
    """Walk pickle opcodes without executing. Returns dangerous calls."""
    findings = []
    strings = []

    for opcode, arg, pos in pickletools.genops(data):
        if isinstance(arg, str):
            strings.append(arg)

        # STACK_GLOBAL: last 2 strings are module + name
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

        # GLOBAL: arg is "module name" as one string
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
    """
    safetensors files are safe by design (no code execution).
    Just check the header looks valid.
    """
    findings = []
    try:
        with open(filepath, "rb") as f:
            header_len = int.from_bytes(f.read(8), "little")
            if header_len > 100_000_000:  # >100MB header = suspicious
                findings.append({
                    "type": "safetensors_header_too_big",
                    "size": header_len,
                })
    except Exception as e:
        findings.append({"type": "safetensors_parse_error", "detail": str(e)})
    return findings


def sha256_file(filepath, chunk_size=1024 * 1024):
    """Hash the file so we can prove it hasn't changed."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_folder(folder):
    """Walk a model folder and scan every file we understand."""
    result = {
        "folder": folder,
        "files": [],
        "findings": [],
        "verdict": "PASS",
    }
    for root, _, files in os.walk(folder):
        for name in files:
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