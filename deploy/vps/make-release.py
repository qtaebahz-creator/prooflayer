"""Build the server release archive on your computer (Windows or Linux).

    python deploy/vps/make-release.py
→ dist/prooflayer-release-<version>.tar.gz and .sha256

Only what the server needs is included (no tests, local reports, keys or databases).
Shell scripts and unit files are converted to LF line endings so Windows checkouts work.
"""
from __future__ import annotations

import hashlib
import io
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INCLUDE = ["src", "pyproject.toml", "README.md", "LICENSE", "examples", "scripts/phase222_integration.py", "deploy/vps"]
TEXT_LF = {".sh", ".service", ".timer", ".template", ".py", ".md", ".toml", ".json"}
FORBIDDEN = (".pem", ".key", ".sqlite3", ".db", ".env")
EXCLUDE_DIRS = {"__pycache__", ".pytest_cache"}


def main() -> int:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    name = f"prooflayer-release-{version}"
    out_dir = ROOT / "dist"
    out_dir.mkdir(exist_ok=True)
    archive = out_dir / f"{name}.tar.gz"
    files: list[Path] = []
    for item in INCLUDE:
        path = ROOT / item
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(p for p in sorted(path.rglob("*")) if p.is_file() and not (set(p.relative_to(ROOT).parts) & EXCLUDE_DIRS))
        else:
            raise SystemExit(f"missing: {item}")
    with tarfile.open(archive, "w:gz") as tar:
        for path in files:
            relative = path.relative_to(ROOT).as_posix()
            if path.suffix.lower() in FORBIDDEN or path.name.endswith(".pyc"):
                raise SystemExit(f"refusing to package a secret/state file: {relative}")
            data = path.read_bytes()
            if path.suffix in TEXT_LF or path.name == "Caddyfile.template":
                data = data.replace(b"\r\n", b"\n")
            info = tarfile.TarInfo(f"{name}/{relative}")
            info.size = len(data)
            info.mode = 0o755 if path.suffix == ".sh" else 0o644
            info.mtime = int(path.stat().st_mtime)
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (out_dir / f"{name}.tar.gz.sha256").write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(f"created {archive}  ({len(files)} files)")
    print(f"sha256  {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
