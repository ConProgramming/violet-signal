#!/usr/bin/env python3
"""Verify source pins and materialize the exact reviewed combined Violet SDK."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / "DEPENDENCIES.json").read_text())


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def verify_checkout(repo, commit):
    if git(repo, "rev-parse", "HEAD").decode().strip() != commit:
        raise ValueError("Dependency does not match its pinned commit")
    if git(repo, "status", "--porcelain", "--untracked-files=no"):
        raise ValueError("Dependency checkout has tracked modifications")


def link(path, source):
    source = source.resolve()
    if path.is_symlink() and path.resolve() == source:
        return
    if path.exists() or path.is_symlink():
        raise ValueError("Dependency destination already exists")
    path.symlink_to(source, target_is_directory=True)


def file_tree(repo, ref, prefix):
    items = {}
    for entry in git(repo, "ls-tree", "-rz", ref, "--", prefix).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError("Unexpected dependency file type")
        path = Path(name.decode()).relative_to(prefix)
        items[path] = (mode, oid)
    if not items:
        raise ValueError("Dependency source tree missing")
    return items


def sdk(repo):
    info = PINS["violet-sdk"]
    prefix = "apps/lib/violet"
    review = info["combined_review_commit"]
    # The local reviewed OS commit contains the combined semantic and vault
    # SDK plus the installer-authorized credential migration API.
    try:
        actual_tree = git(repo, "rev-parse", f"{review}:{prefix}").decode().strip()
    except subprocess.CalledProcessError as error:
        raise ValueError("Supply a local VioletOS repository containing the pinned combined review commit") from error
    if actual_tree != info["combined_sdk_tree"]:
        raise ValueError("The combined review commit's SDK tree differs from the pin")
    combined = file_tree(repo, review, prefix)
    dest = ROOT / "violet-sdk"
    if not dest.exists():
        dest.mkdir()
        for path, (mode, oid) in combined.items():
            target = dest / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git(repo, "cat-file", "blob", oid))
            target.chmod(int(mode[-3:], 8))
    actual = {f.relative_to(dest) for f in dest.rglob("*") if f.is_file()}
    if actual != combined.keys():
        raise ValueError("SDK file inventory differs from the pinned combined tree")
    for path, (mode, oid) in combined.items():
        b = (dest / path).read_bytes()
        if hashlib.sha1(f"blob {len(b)}\0".encode() + b).hexdigest() != oid:
            raise ValueError(f"SDK file differs from pinned tree: {path}")
        if ((dest / path).stat().st_mode & 0o777) != int(mode[-3:], 8):
            raise ValueError(f"SDK file mode differs from pinned tree: {path}")
    print(f"Verified {len(combined)} exact Violet SDK files")


def adapter(repo):
    info = PINS["violet-rune"]
    tree = file_tree(repo, info["commit"], info["path"])
    dest = ROOT / "violet-rune"
    # Materialize the reviewed Rune adapter without vendoring its sources in
    # this repository. Resolve local pinned dependencies to the same physical
    # SDK and Rune trees used by the rest of the app.
    def source_bytes(path, oid):
        data = git(repo, "cat-file", "blob", oid)
        if path == Path("Cargo.toml"):
            source = data.decode().replace('path = "../violet"', 'path = "../violet-sdk"')
            rune = PINS["rune"]["commit"]
            pattern = (r'(?m)^(rune-[a-z-]+) = \{ git = "https://github.com/anomalyco/rune.git", rev = "'
                       + rune + '"')
            source, count = re.subn(pattern, lambda m: (
                m.group(1) + ' = { path = "../rune/crates/' + m.group(1) + '"'
            ), source)
            if count != 5:
                raise ValueError("Unexpected Rune adapter dependency manifest")
            return source.encode()
        return data
    existed = dest.exists()
    if not existed:
        dest.mkdir()
    for path, (mode, oid) in tree.items():
        expected = source_bytes(path, oid)
        file = dest / path
        if existed:
            if file.read_bytes() != expected:
                raise ValueError(f"Generated adapter differs from pinned source: {path}")
        else:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(expected)
            file.chmod(int(mode[-3:], 8))
    actual = {f.relative_to(dest) for f in dest.rglob("*") if f.is_file()}
    if actual != tree.keys():
        raise ValueError("Adapter file inventory differs from its pinned source")
    print(f"Verified {len(tree)} reviewed Violet Rune adapter files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--libsignal", type=Path, required=True)
    parser.add_argument("--rune", type=Path, required=True)
    parser.add_argument("--violet-repository", type=Path, required=True,
                        help="Local VioletOS repository containing the reviewed combined SDK and Rune adapter commits")
    args = parser.parse_args()
    for name in ("libsignal", "rune"):
        repo = getattr(args, name)
        verify_checkout(repo, PINS[name]["commit"])
        link(ROOT / name, repo)
    sdk(args.violet_repository)
    adapter(args.violet_repository)
    print("Pinned dependency source verified")


if __name__ == "__main__":
    main()
