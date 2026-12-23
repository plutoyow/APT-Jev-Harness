"""Validate the pinned runtime without importing it. An authorized local copy supplies JevHarness."""
from pathlib import Path
import argparse
import hashlib
import os
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = "b43f7c46a989c66398e1639aa6cd33831664b77eddbfe1b6823696611531afd1"
PREFIX = "src/upstream/auto_jev/"
EXTERNAL = {PREFIX + f for f in ("__init__.py", "runtime.py", "flow.py", "spec.py")}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def checked(path, digest):
    require(path.is_file() and not path.is_symlink(), f"Missing or unsafe file: {path}")
    body = path.read_bytes()
    require(hashlib.sha256(body).hexdigest() == digest, f"SHA-256 mismatch: {path}")
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--source-only", action="store_true", help="Verify the files supplied with this repository")
    modes.add_argument("--upstream", type=Path, help="Root of an authorized JevHarness copy containing auto_jev/")
    args = parser.parse_args()
    os.umask(0o077)
    lines = checked(ROOT / "RUNTIME.sha256", LOCK).decode("utf8").splitlines()
    files = {k: h for h, k in (line.split("  ", 1) for line in lines)}
    require(len(lines) == len(files) == 91 and EXTERNAL <= files.keys(), "Unexpected release inventory")
    for name, digest in files.items():
        if name not in EXTERNAL:
            p = ROOT / name
            require(p.resolve() == p, f"Symlink in path: {name}")
            checked(p, digest)
    if args.source_only:
        print("OK: 87 supplied runtime files. Four external files, image and APT-Jev are outside this check.")
        return
    target = ROOT / "src/upstream/auto_jev"
    require(target.resolve() == target, "Unsafe upstream directory")
    if args.upstream is not None:
        repo = args.upstream.expanduser().resolve(strict=True)
        module = repo / "auto_jev"
        require(module.resolve() == module, "Unsafe source module directory")
        data = {Path(k).name: checked(module / Path(k).name, files[k]) for k in sorted(EXTERNAL)}
        if not target.exists():
            target.parent.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
                stage = Path(tmp) / "auto_jev"
                stage.mkdir()
                for name, content in data.items():
                    (stage / name).write_bytes(content)
                require(not target.exists(), "Target changed. Inspect the existing module.")
                stage.rename(target)
    require(target.is_dir(), "External dependency absent. Use --upstream /path/to/authorized/JevHarness")
    for name in sorted(EXTERNAL):
        checked(ROOT / name, files[name])
    print("OK: 91 runtime files. Model and runtime image require separate verification.")


if __name__ == "__main__":
    main()
