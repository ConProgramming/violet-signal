#!/usr/bin/env python3
"""Verify public source pins and materialize the exact combined Violet SDK."""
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


def tree_oid(files):
    """Hash the combined Git tree using its pinned blob identities and modes."""
    root = {}
    for path, item in files.items():
        branch = root
        for component in path.parts[:-1]:
            branch = branch.setdefault(component, {})
        branch[path.name] = item

    def digest(branch):
        entries = bytearray()
        for name, item in sorted(branch.items(), key=lambda entry: (
            entry[0].encode() + (b"/" if isinstance(entry[1], dict) else b"")
        )):
            mode, oid = ("40000", digest(item)) if isinstance(item, dict) else item
            entries.extend(mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid))
        return hashlib.sha1(f"tree {len(entries)}\0".encode() + entries).hexdigest()

    return digest(root)


def sdk(repo):
    info = PINS["violet-sdk"]
    prefix = "apps/lib/violet"
    base = file_tree(repo, info["base"], prefix)
    semantic = file_tree(repo, info["semantic_sdk_commit"], prefix)
    vault = file_tree(repo, info["credential_vault_commit"], prefix)
    combined = dict(semantic)
    # The two public PRs share a base. Overlay only the credential SDK changes
    # and refuse an overlap rather than silently choosing source versions.
    for path in base.keys() | vault.keys():
        if base.get(path) == vault.get(path):
            continue
        if base.get(path) != semantic.get(path):
            raise ValueError(f"Overlapping SDK modification: {path}")
        if path in vault:
            combined[path] = vault[path]
        else:
            combined.pop(path, None)
    if tree_oid(combined) != info["combined_sdk_tree"]:
        raise ValueError("The public SDK overlay differs from the pinned combined tree")
    auxiliary = info["auxiliary_source"]
    auxiliary_path = Path(auxiliary["path"])
    auxiliary_oid = git(repo, "rev-parse", f"{info['base']}:{auxiliary_path.as_posix()}").decode().strip()
    if auxiliary_oid != auxiliary["blob"]:
        raise ValueError("The SDK's shared Wi-Fi credential source differs from the pin")
    dest = ROOT / "violet-sdk"
    if not dest.exists():
        # wifi.rs includes the radio's shared credential parser relative to
        # the original OS source hierarchy. Materialize that exact slice and
        # link the SDK directory into the app rather than flattening it.
        snapshot = ROOT / ".build" / ("violet-sdk-public-" + info["combined_sdk_tree"][:12])
        sdk_path = snapshot / prefix
        for path, (mode, oid) in combined.items():
            target = sdk_path / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                target.write_bytes(git(repo, "cat-file", "blob", oid))
                target.chmod(int(mode[-3:], 8))
        auxiliary_target = snapshot / auxiliary_path
        auxiliary_target.parent.mkdir(parents=True, exist_ok=True)
        if not auxiliary_target.exists():
            auxiliary_target.write_bytes(git(repo, "cat-file", "blob", auxiliary_oid))
            auxiliary_target.chmod(0o644)
        link(dest, sdk_path)
    actual = {f.relative_to(dest) for f in dest.rglob("*") if f.is_file()}
    if actual != combined.keys():
        raise ValueError("SDK file inventory differs from the pinned combined tree")
    for path, (mode, oid) in combined.items():
        b = (dest / path).read_bytes()
        if hashlib.sha1(f"blob {len(b)}\0".encode() + b).hexdigest() != oid:
            raise ValueError(f"SDK file differs from pinned tree: {path}")
        if ((dest / path).stat().st_mode & 0o777) != int(mode[-3:], 8):
            raise ValueError(f"SDK file mode differs from pinned tree: {path}")
    resolved_sdk = dest.resolve()
    if resolved_sdk.parts[-3:] != ("apps", "lib", "violet"):
        raise ValueError("SDK source needs the original OS hierarchy for the shared credential parser")
    auxiliary_target = resolved_sdk.parents[2] / auxiliary_path
    data = auxiliary_target.read_bytes()
    if hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() != auxiliary_oid:
        raise ValueError("The SDK's shared Wi-Fi credential source differs from the pin")
    print(f"Verified {len(combined)} exact Violet SDK files and its shared credential source")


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
                        help="Local public VioletOS fork checkout containing the pinned PR and Rune adapter commits")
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
