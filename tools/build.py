#!/usr/bin/env python3
"""Offline host tests and privacy-remapped AArch64 Violet release builds."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TRIPLE = "aarch64-unknown-linux-musl"


def run(args, env):
    subprocess.run([str(arg) for arg in args], cwd=ROOT, env=env, check=True)


def remaps(cargo_home, output):
    pairs = [(Path.home(), "/__build/home"), (cargo_home, "/__build/cargo"),
             (output, "/__build/output"), (ROOT, "/__src/signal")]
    for name in ("libsignal", "rune", "violet-sdk", "violet-rune"):
        path = ROOT / name
        if path.exists():
            resolved = path.resolve()
            pairs.extend([(path, f"/__src/{name}"), (resolved, f"/__src/{name}")])
            if name == "violet-sdk":
                # The pinned SDK includes a shared parser from the OS target tree.
                targets = resolved.parents[2] / "targets"
                pairs.append((targets, "/__src/violet-sdk-targets"))
    # Specific paths follow their broad ancestors.
    return sorted(set(pairs), key=lambda pair: len(str(pair[0])))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--toolchain", type=Path, required=True)
    p.add_argument("--cargo-home", type=Path, required=True)
    p.add_argument("--target-dir", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=2)
    p.add_argument("--test", action="store_true")
    p.add_argument("--experimental", action="store_true", help="Enable the unverified full-preview features")
    p.add_argument("--component", choices=("live-app", "live-messages", "rune-chat",
                                           "history-transfer", "live-link"), default="live-app")
    p.add_argument("--guest", action="store_true")
    p.add_argument("--violet-tools", type=Path)
    p.add_argument("--stock", type=Path)
    p.add_argument("--zig", type=Path)
    p.add_argument("--libclang", type=Path, required=True)
    p.add_argument("--libcxx", type=Path)
    p.add_argument("--libcxxabi", type=Path)
    p.add_argument("--libunwind", type=Path)
    args = p.parse_args()
    if args.experimental and args.component != "live-app":
        p.error("Experimental features apply to the live-app only")
    if args.guest and (args.test or args.component != "live-app" or
                       not all(getattr(args, name) for name in
                               ("violet_tools", "stock", "zig", "libcxx", "libcxxabi", "libunwind"))):
        p.error("Guest builds require the live-app and the pinned Violet tools, Zig and C++ archives")
    for name in ("toolchain", "cargo_home", "target_dir", "violet_tools",
                 "stock", "zig", "libclang", "libcxx", "libcxxabi", "libunwind"):
        path = getattr(args, name)
        if path is not None:
            setattr(args, name, path.resolve())
    args.target_dir.mkdir(parents=True, exist_ok=True)
    compiler = args.toolchain / "bin/rustc"
    version = subprocess.check_output([str(compiler), "--version"], text=True)
    if not version.startswith("rustc 1.99.1 "):
        p.error("Rust toolchain must be the pinned 1.99.1 build")
    env = dict(os.environ, CARGO_HOME=str(args.cargo_home), RUSTC=str(compiler),
               CARGO_TARGET_DIR=str(args.target_dir), CARGO_NET_OFFLINE="true",
               LIBCLANG_PATH=str(args.libclang), CMAKE_GENERATOR="Ninja",
               DYLD_LIBRARY_PATH=str(args.toolchain / "lib"))
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    cargo = [args.toolchain / "bin/cargo", "test" if args.test else "build",
             "--manifest-path", ROOT / args.component / "Cargo.toml",
             "--release", "--jobs", args.jobs, "--offline", "--locked"]
    if args.experimental:
        cargo += ["--features", "experimental"]
    if args.test:
        cargo += ["--", "--test-threads=1"]
    elif args.component == "live-app":
        cargo += ["--bin", "signal-violet-live"]
    if args.guest:
        if subprocess.check_output([str(args.zig), "version"], text=True).strip() != "0.15.2":
            p.error("Zig must be 0.15.2")
        env["PATH"] = str(args.stock / "bin") + os.pathsep + env["PATH"]
        pairs = remaps(args.cargo_home, args.target_dir)
        flags = [f"--remap-path-prefix={physical}={logical}" for physical, logical in pairs]
        # Preserve the already validated Violet static PIE ABI and RELRO seal.
        seal = args.target_dir / "relro-seal.o"
        run([compiler, "--edition=2021", "--crate-type=lib", "--emit=obj",
             "-C", "opt-level=2", "-C", "panic=abort", "-C", "relocation-model=pic",
             "-C", "codegen-units=1", "--target", TRIPLE, *flags,
             args.violet_tools / "relro_seal.rs", "-o", seal], env)
        crt = args.toolchain / f"lib/rustlib/{TRIPLE}/lib/self-contained"
        linker = args.toolchain / "lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
        flags += ["-C", "target-cpu=cortex-a53", "-C", "target-feature=-outline-atomics",
                  "-C", "linker-flavor=ld.lld", "-C", "relocation-model=pic",
                  "-C", "link-self-contained=no", "-C", "strip=symbols",
                  "-L", f"native={args.libcxx.parent}"]
        for arg in ["-pie", "--no-dynamic-linker", "-static", "-z", "text", "-z", "relro",
                    crt / "rcrt1.o", crt / "crti.o", crt / "crtbeginS.o", f"-L{crt}",
                    seal, args.libcxxabi, args.libunwind, crt / "crtendS.o", crt / "crtn.o"]:
            flags += ["-C", f"link-arg={arg}"]
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
        env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"] = str(linker)
        cross = ROOT / "tools/cross"
        env["SIGNAL_ZIG"] = str(args.zig)
        # Keep compiler cache writes in the selected build directory by default.
        # An explicit prewarmed Zig cache can still be supplied in the environment.
        for name, folder in (("ZIG_GLOBAL_CACHE_DIR", "zig-global-cache"),
                             ("ZIG_LOCAL_CACHE_DIR", "zig-cache")):
            env.setdefault(name, str(args.target_dir / folder))
            Path(env[name]).mkdir(parents=True, exist_ok=True)
        env["CC_aarch64_unknown_linux_musl"] = str(cross / "zig-cc")
        env["CXX_aarch64_unknown_linux_musl"] = str(cross / "zig-cxx")
        env["AR_aarch64_unknown_linux_musl"] = str(args.stock / "bin/llvm-ar")
        env["VIOLET_LLVM_AR"] = env["AR_aarch64_unknown_linux_musl"]
        env["VIOLET_LLVM_RANLIB"] = str(args.stock / "bin/llvm-ranlib")
        env["CC_SHELL_ESCAPED_FLAGS"] = "1"
        import shlex
        mapping = " ".join(shlex.quote(f"-ffile-prefix-map={physical}={logical}")
                           for physical, logical in pairs)
        env["CFLAGS_aarch64_unknown_linux_musl"] = "-fPIC " + mapping
        env["CXXFLAGS_aarch64_unknown_linux_musl"] = "-fPIC " + mapping
        env["CMAKE_TOOLCHAIN_FILE_aarch64_unknown_linux_musl"] = str(cross / "aarch64-musl.cmake")
        env["BORING_BSSL_SYSROOT_aarch64_unknown_linux_musl"] = str(args.stock / "sysroot" / TRIPLE)
        env["BORING_BSSL_RUST_CPPLIB_aarch64_unknown_linux_musl"] = "static=c++"
        cargo += ["--target", TRIPLE]
    else:
        env["CC_aarch64_apple_darwin"] = "/usr/bin/clang"
        env["CXX_aarch64_apple_darwin"] = "/usr/bin/clang++"
        env["AR_aarch64_apple_darwin"] = "/usr/bin/ar"
    run(cargo, env)
    if args.guest:
        sys.path.insert(0, str(args.violet_tools))
        import elf_check
        binary = args.target_dir / TRIPLE / "release/signal-violet-live"
        data = binary.read_bytes()
        details = elf_check.inspect(data, "aarch64")
        if not details or not details["pie"] or elf_check.problems(details):
            raise SystemExit("Guest ELF verification failed")
        private_paths = [str(path).encode() for path, _ in pairs]
        if any(path in data for path in private_paths) or b"/Users/" in data:
            raise SystemExit("Guest ELF retains a local path; release blocked")
        print(f"Validated private-path-free AArch64 ELF ({len(data):,} bytes)")


if __name__ == "__main__":
    main()
