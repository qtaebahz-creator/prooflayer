#!/usr/bin/env python3
"""Build a clean, publishable copy of ProofLayer next to the working folder.

The working folder is never modified. The copy:
  * leaves out local state and build output (.venv, dist, egg-info, local Trivy reports, caches);
  * moves root-level milestone notes (PHASE*, README_PHASE*, REBUILD_*, ...) into docs/history/;
  * with --milestones, also moves the phaseNN/ and milestones/REPORTS/ folders into milestones/ and rewrites
    the paths that tests, scripts and docs use to reach them;
  * replaces the given local profile path(s) with %USERPROFILE% (--redact-path);
  * adds a vulnerability-reporting section to SECURITY.md if missing;
  * refuses to finish if a private key, a token or any --forbid word is still present.

Usage (Python 3.10+):
    python scripts/export_public_copy.py <working-folder> <new-empty-folder> --milestones \\
        --redact-path "C:\\Users\\<you>" --forbid "<your name>" --forbid "<your GitHub user>"
        [--author "<your full name>"]   # allowed only in NOTICE, pyproject.toml and README.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

# local-reports/ folders hold per-run output written by gates and tests on the operator's machine.
EXCLUDE_DIRS = {".venv", "__pycache__", "dist", "build", ".pytest_cache", "_reference", "upload", ".git", "local-reports"}
EXCLUDE_PATHS = {"milestones/phase33/local-reports", "milestones/phase223/local-reports", "milestones/phase27/artifacts"}
EXCLUDE_ROOT_FILES = {"python", ".coverage"}
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".egg-info")
MILESTONE_MODULES: set[str] = set()
# Hand-reviewed edits for tests that build milestone paths in ways a generic rule cannot see.
# Each "old" text must exist exactly once, otherwise the export stops.
MILESTONE_PATCHES = {
    "tests/test_phase69_evidence.py": [("'phase65','phase64')", "'milestones/phase65','milestones/phase64')")],
    "tests/test_phase70_lifecycle.py": [(",'phase65')", ",'milestones/phase65')")],
    "tests/test_phase72_security.py": [("(ROOT/f'phase{phase}')", "(ROOT/f'milestones/phase{phase}')")],
    "tests/test_phase48_provenance.py": [("target=root/'milestones/phase47';target.mkdir()",
                                          "target=root/'milestones/phase47';target.mkdir(parents=True)")],
}
HISTORY_ROOT_FILE = re.compile(
    r"^(PHASE.*|README_PHASE.*|REBUILD_PHASE.*|WINDOWS_TEST_FIX_README\.md|CHANGELOG-v0\.7\.md|README-v0\.7-FOUNDATION\.md)$"
)
MILESTONE_DIR = re.compile(r"^(phase\d+[a-z0-9-]*|REPORTS)$")
TEXT_SUFFIXES = {".py", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".ps1", ".sh", ".cfg", ".ini",
                 ".sql", ".service", ".timer", ".template", ".conf", ".caddyfile", ""}
# Files where --author may appear verbatim. Anywhere else a --forbid word still stops the export.
AUTHOR_FILES = {"NOTICE", "pyproject.toml", "README.md", "docs/index.html"}
FORBIDDEN = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40,}")),
    ("token", re.compile(r"ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|gh[osu]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{10,}")),
]


def personal_patterns(paths: list[str]) -> list[tuple[re.Pattern, str]]:
    """Each --redact-path (e.g. C:\\Users\\Name) is replaced by %USERPROFILE% in every spelling."""
    patterns = []
    for raw in paths:
        parts = [p for p in re.split(r"[\\/]+", raw) if p]
        for sep in ("\\\\", "\\", "/"):
            patterns.append((re.compile(re.escape(sep.join(parts)), re.I), "%USERPROFILE%"))
    return patterns


SECURITY_REPORTING = """

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private
vulnerability reporting instead: open the repository's **Security** tab and choose
**Report a vulnerability**. Include the affected version, steps to reproduce, and the
impact you observed. You will get an acknowledgement as soon as possible; fixes are
released together with an advisory and credit for the reporter if desired.

ProofLayer is a reference implementation and pilot candidate, **not** a production
authorization service; see "Required production controls" above.
"""
HISTORY_README = """# Project history

ProofLayer was built in many small, separately verified phases. The notes in this folder
(`PHASE*_README.md`, `PHASE*_START_HERE.md`, reports and checksum files) are the original
step-by-step records, kept unchanged for transparency except that the owner's local Windows
profile path was replaced with `%USERPROFILE%`.

Checksum manifests in this folder describe the original layout, where these files lived at
the repository root and `phaseNN/` folders were top-level. They are historical evidence,
not part of the current build.

Start with the main [README](../../README.md) instead.
"""
MILESTONES_README = """# Milestone evidence

Each `phaseNN/` folder holds the configuration, scripts and evidence produced by one
development milestone. `milestones/REPORTS/` holds early test outputs. The current code lives in
`src/`, tests in `tests/`, and deployment tooling in `deploy/`. Milestone notes are in
[`docs/history/`](../docs/history/).
"""


def excluded(rel: Path, is_dir: bool) -> bool:
    parts = rel.parts
    if any(p in EXCLUDE_DIRS or p.endswith(".egg-info") for p in parts):
        return True
    posix = rel.as_posix()
    if any(posix == e or posix.startswith(e + "/") for e in EXCLUDE_PATHS):
        return True
    if len(parts) == 1 and not is_dir and parts[0] in EXCLUDE_ROOT_FILES:
        return True
    return not is_dir and rel.name.endswith(EXCLUDE_SUFFIXES)


def destination(rel: Path, milestones: bool) -> Path:
    if len(rel.parts) == 1 and HISTORY_ROOT_FILE.match(rel.name):
        return Path("docs/history") / rel
    if milestones and MILESTONE_DIR.match(rel.parts[0]) and len(rel.parts) >= 1:
        return Path("milestones") / rel
    return rel


def rewrite_paths(text: str, milestone_names: list[str], history_names: set[str],
                  *, python: bool = False, root_depth: int | None = None) -> str:
    # ROOT / 'docs/history/PHASE82_START_HERE.md'  ->  ROOT / 'docs/history/PHASE82_START_HERE.md'
    def history(m: re.Match) -> str:
        return m.group(1) + m.group(2) + ("docs/history/" if m.group(3) in history_names else "") + m.group(3)
    text = re.sub(r"(ROOT\s*/\s*)(['\"])([A-Za-z0-9_.-]+)", history, text)
    # Markdown links to a root history file:  [x](docs/history/PHASE227_README.md)  ->  [x](docs/history/PHASE227_README.md)
    text = re.sub(r"(\]\()([A-Za-z0-9_.-]+)(\))",
                  lambda m: m.group(1) + ("docs/history/" if m.group(2) in history_names else "") + m.group(2) + m.group(3),
                  text)
    if not milestone_names:
        return text
    names = "|".join(re.escape(n) for n in sorted(milestone_names, key=len, reverse=True))
    # 1. a milestone folder used as a path segment:  milestones/phase32/Caddyfile  milestones/phase32\x  ./milestones/phase32/  .\milestones\phase32\
    text = re.sub(r"(?<![\w./\\-])(" + names + r")(?=[/\\])", r"milestones/\1", text)
    text = re.sub(r"(\.[/\\])(" + names + r")(?=[/\\'\"\s]|$)",
                  lambda m: m.group(1) + "milestones" + m.group(1)[1] + m.group(2), text, flags=re.M)
    # 2. a quoted folder joined to a path:  ROOT / 'milestones/phase32'   Path(...)/"milestones/phase33"
    text = re.sub(r"(/\s*)(['\"])(" + names + r")(['\"])", r"\1\2milestones/\3\4", text)
    # 2b. anchored ignore rules such as "/phase33/local-reports/" (.gitignore, .dockerignore)
    text = re.sub(r"(?m)^(!?/)(" + names + r")(?=/)", r"\1milestones/\2", text)
    if python:
        # 3. imports of milestone packages
        text = re.sub(r"(?m)^(\s*)from (" + names.replace("-", "_") + r")((?:\.\w+)*) import ",
                      r"\1from milestones.\2\3 import ", text)
        text = re.sub(r"(?m)^(\s*)import (" + names.replace("-", "_") + r")(\.\w+)*\s*$",
                      lambda m: f"{m.group(1)}import milestones.{m.group(2)}{m.group(3) or ''} as {m.group(2)}", text)
        # 3b. dynamic module strings: __import__('milestones.phase102.drill'), mock.patch('milestones.phase92.restore.X')
        if MILESTONE_MODULES:
            text = re.sub(r"(['\"])((?:" + names.replace("-", "_") + r")\.\w+)",
                          lambda m: m.group(1) + ("milestones." if m.group(2) in MILESTONE_MODULES else "") + m.group(2),
                          text)
        # 3c. __import__('milestones.phase52.ha').phase52.ha  ->  .phase52.ha  (__import__ returns the top package)
        text = re.sub(r"(__import__\((['\"])milestones\.(\w+)\.(\w+)\2\))\.\4\b", r"\1.\3.\4", text)
        # 4. files moved one level deeper: the parents[] index that meant the repository root grows by one
        if root_depth is not None:
            text = re.sub(r"parents\[" + str(root_depth) + r"\]", f"parents[{root_depth + 1}]", text)
    for _ in range(3):
        text = text.replace("milestones/", "milestones/").replace("milestones\\milestones\\", "milestones\\")
    return text


def rehash_manifests(dst: Path) -> list[str]:
    """Milestone checksum manifests ({relative path: sha256}) are recomputed for the published tree,
    because rewriting paths changed the files they describe. Two passes cover manifests of manifests."""
    changed: set[str] = set()
    hexre = re.compile(r"^[0-9a-f]{64}$")
    for _ in range(2):
        for path in sorted((dst / "milestones").rglob("*.json")):
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            tables = [doc] if isinstance(doc, dict) else []
            tables += [v for v in (doc.values() if isinstance(doc, dict) else []) if isinstance(v, dict)]
            updated = False
            for table in tables:
                entries = [(k, v) for k, v in table.items() if isinstance(v, str) and hexre.match(v)]
                if not entries or len(entries) != len(table):
                    continue
                for key, value in entries:
                    for base in (dst, path.parent):
                        candidate = base / key
                        if candidate.is_file():
                            digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
                            if digest != value:
                                table[key] = digest
                                updated = True
                            break
            if updated:
                path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
                changed.add(path.relative_to(dst).as_posix())
    return sorted(changed)


def is_text(path: Path, data: bytes) -> bool:
    if path.suffix.lower() not in TEXT_SUFFIXES and not path.name.startswith(("Dockerfile", "Caddyfile", "compose")):
        return False
    if len(data) > 3_000_000:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source")
    parser.add_argument("destination")
    parser.add_argument("--milestones", action="store_true", help="also move phaseNN/ and milestones/REPORTS/ into milestones/")
    parser.add_argument("--redact-path", action="append", default=[],
                        help="a local profile path to replace with %%USERPROFILE%% (repeatable)")
    parser.add_argument("--forbid", action="append", default=[],
                        help="a word that must not appear anywhere in the copy, e.g. your name (repeatable)")
    parser.add_argument("--author", default=None,
                        help="the author's name exactly as published; allowed only in " + ", ".join(sorted(AUTHOR_FILES)))
    parser.add_argument("--allow-phrase", action="append", default=[],
                        help="an exact public phrase (e.g. the repository URL) allowed only in the author files")
    args = parser.parse_args()
    src = Path(args.source).resolve()

    def author_view(rel_posix: str, text: str) -> str:
        """Text to scan: in the author files, the published name and allowed phrases are removed first."""
        if rel_posix not in AUTHOR_FILES:
            return text
        for phrase in ([args.author] if args.author else []) + args.allow_phrase:
            text = text.replace(phrase, "")
        return text
    dst = Path(args.destination).resolve()
    if not (src / "pyproject.toml").is_file() or not (src / "src" / "prooflayer").is_dir():
        sys.exit("source does not look like the ProofLayer working folder")
    if dst.exists() and any(dst.iterdir()):
        sys.exit(f"destination must be new or empty: {dst}")
    if src == dst or src in dst.parents:
        sys.exit("destination must be outside the working folder")

    files = [p for p in sorted(src.rglob("*")) if p.is_file() and not excluded(p.relative_to(src), False)
             and not any(excluded(Path(*p.relative_to(src).parts[:i]), True) for i in range(1, len(p.relative_to(src).parts)))]
    history_names = {p.name for p in src.iterdir() if p.is_file() and HISTORY_ROOT_FILE.match(p.name)}
    milestone_names = [p.name for p in src.iterdir() if p.is_dir() and MILESTONE_DIR.match(p.name)] if args.milestones else []

    if args.milestones:
        MILESTONE_MODULES.update(f"{p.parent.name}.{p.stem}" for name in milestone_names
                                 for p in (src / name).glob("*.py"))
    personal = personal_patterns(args.redact_path)
    forbidden = FORBIDDEN + [(f"forbidden word #{i + 1}", re.compile(re.escape(w), re.I)) for i, w in enumerate(args.forbid)]
    manifest, personal_replacements, problems = {}, 0, []
    for path in files:
        rel = path.relative_to(src)
        target_rel = destination(rel, args.milestones)
        data = path.read_bytes()
        if is_text(path, data):
            text = data.decode("utf-8")
            for pattern, repl in personal:
                text, n = pattern.subn(lambda _m, r=repl: r, text)
                personal_replacements += n
            if not target_rel.as_posix().startswith("docs/history/"):
                moved = target_rel.parts[0] == "milestones" and rel.parts[0] != "milestones"
                text = rewrite_paths(
                    text, milestone_names, history_names,
                    python=path.suffix == ".py",
                    root_depth=(len(rel.parts) - 1) if moved and path.suffix == ".py" else None,
                )
            # The published author line (and allowed public phrases) may appear only in the author files.
            scanned = author_view(target_rel.as_posix(), text)
            for label, pattern in forbidden:
                if pattern.search(scanned):
                    problems.append(f"{label}: {target_rel.as_posix()}")
            data = text.encode("utf-8")
        else:
            for label, pattern in forbidden[2:]:
                if pattern.search(author_view(target_rel.as_posix(), data.decode("latin-1"))):
                    problems.append(f"{label} (binary): {target_rel.as_posix()}")
        out = dst / target_rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        shutil.copymode(path, out)
        manifest[target_rel.as_posix()] = hashlib.sha256(data).hexdigest()

    if args.milestones:
        for rel_name, edits in MILESTONE_PATCHES.items():
            target = dst / rel_name
            text = target.read_text(encoding="utf-8")
            for before, after in edits:
                if text.count(before) != 1:
                    sys.exit(f"patch target not found exactly once in {rel_name}: {before!r}")
                text = text.replace(before, after)
            target.write_text(text, encoding="utf-8")
            manifest[rel_name] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        rehashed = rehash_manifests(dst)
    else:
        rehashed = []
    (dst / "docs" / "history").mkdir(parents=True, exist_ok=True)
    (dst / "docs" / "history" / "README.md").write_text(HISTORY_README, encoding="utf-8")
    if args.milestones:
        (dst / "milestones" / "README.md").write_text(MILESTONES_README, encoding="utf-8")
    security = dst / "SECURITY.md"
    if security.is_file() and "Reporting a vulnerability" not in security.read_text(encoding="utf-8"):
        security.write_text(security.read_text(encoding="utf-8").rstrip() + SECURITY_REPORTING, encoding="utf-8")

    ignore = dst / ".gitignore"
    if ignore.is_file() and "local-reports/" not in ignore.read_text(encoding="utf-8").splitlines():
        ignore.write_text(ignore.read_text(encoding="utf-8").rstrip() +
                          "\n\n# Per-run gate and test output (any milestone)\nlocal-reports/\n", encoding="utf-8")
    (dst / "EXPORT_MANIFEST.json").write_text(json.dumps({
        "source": src.name, "milestones": args.milestones, "files": len(manifest),
        "personalPathReplacements": personal_replacements,
        "rehashedManifests": rehashed, "sha256": manifest,
    }, indent=1) + "\n", encoding="utf-8")
    root_entries = sorted(p.name + ("/" if p.is_dir() else "") for p in dst.iterdir())
    print(f"exported {len(manifest)} files to {dst}")
    print(f"personal path replacements: {personal_replacements}")
    print(f"milestone manifests re-hashed for the new layout: {len(rehashed)}")
    print(f"root entries ({len(root_entries)}): {' '.join(root_entries)}")
    if problems:
        print("STOP — sensitive content still present. Do NOT publish this folder; fix the source and export again:")
        for item in problems:
            print("  " + item)
        return 1
    print("sensitive-content check: clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
