"""Build an uploadable, deterministic plugin ZIP from the repository's canonical skill."""
import argparse
import json
from pathlib import Path
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / ".agents"


def package_files():
    files = [
        PACKAGE / "plugin.json", PACKAGE / ".codex-plugin/plugin.json",
        PACKAGE / ".claude-plugin/plugin.json", PACKAGE / ".claude-plugin/icon.png", PACKAGE / "README.md",
    ]
    for folder in ("assets", "skills"):
        for path in sorted((PACKAGE / folder).rglob("*")):
            if path.is_symlink():
                raise ValueError(f"Plugin content must be self-contained: {path}")
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files.append(path)
    members = {path.relative_to(PACKAGE).as_posix(): path for path in files}
    for name in ("LICENSE", "NOTICE"):
        for candidate in (PACKAGE / name, ROOT / name):
            if candidate.is_file():
                members[name] = candidate
                break
    return members


def build(output):
    members = package_files()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        staged = Path(temp) / "package.zip"
        with ZipFile(staged, "w") as archive:
            for name, path in sorted(members.items()):
                entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                entry.compress_type = ZIP_DEFLATED
                archive.writestr(entry, path.read_bytes())
        staged.replace(output)


if __name__ == "__main__":
    version = json.loads((PACKAGE / "plugin.json").read_text())["version"]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "release" / f"pqc-migration-{version}.zip")
    args = parser.parse_args()
    build(args.output)
    print(args.output)
