# Signal for Violet

Native, independent Signal linked-device client for VioletOS. This source
candidate provides the Rune inbox, contact lookup, foreground direct text
messaging, durable encrypted outbox and inbound delivery/read state. It also
supports receiving and opening authenticated direct and existing GroupV2
media, long text, and privacy-padded encrypted file sending. A
separate optional history link requests and restores supported direct-text
history; it describes partial imports as partial.

The Signal protocol implementation is pinned upstream libsignal. The app
does not synthesize contacts or message results for the linked-account path.
The independent Rune chat crate accepts engine snapshots and intents. Its
strict semantic allowlist excludes recipient fields, names, message contents,
credentials and draft values. File inspection, message previews and network
receipts use the existing Violet app and encrypted Storage interfaces.

## Local installation scope

- AArch64 Violet image with the app-bound credential vault and stable
  semantic SDK from VioletOS drafts #316 and #315.
- A fresh app installation using the native Store's bundled VBDL path and
  the paired digest-bound `violet-install.json` descriptor.
- On Violet runtimes with the authorized background-session feature, the
  inbox offers **Background sync**. Approve Violet's trusted system sheet to
  continue the existing connection, encrypted message sync and durable outbox
  processing while behind another app. A content-free native notification
  reports incoming activity.
- A healthy session may renew its ten-minute watchdog within its approved
  scope. Awake-only runtimes end the session on lock or screen-off. A runtime
  supporting the separately approved locked scope may retain the warmed
  transport through lock and screen-off while CPU and network execution
  continue. Trusted overlays, memory pressure and authorization loss revoke
  either scope. The app discards its Rune view when hidden and cannot open a
  fresh vault while hidden or locked. Runtimes without background-session support use
  foreground-only messaging. See [BACKGROUND.md](BACKGROUND.md) for the
  scope and revocation details.
- Normal in-place upgrades require trusted installer and credential migration
  work described in [UPGRADE.md](UPGRADE.md).
- Existing GroupV2 conversations are discovered from authenticated incoming
  messages. Current membership and per-member delivery for text and files
  use the group transport described in [GROUPS.md](GROUPS.md). The inbox's
  **New → New group** flow supports explicit full-member creation from eligible
  contacts. Live service creation awaits an authorized account trial.
  Voice/video playback and full historical archive fidelity remain separate work.

To link a fresh authorized installation, choose **Link this device**, grant
network access as requested, and scan the one-time code from Signal's Linked
devices screen. Confirm on both devices. A failed or interrupted registration
does not automatically retry an uncertain request; the app retains protected
pending state with explicit recovery options.

## Attachment import and send

Violet does not currently expose a native system document picker to this
app. On an authorized emulator, stage one explicitly selected local file:

```sh
python3 tools/import-attachment.py /path/to/document.pdf \
  --violet-cli /path/to/VioletOS/tools/violet_emu.py \
  --support-dir /path/to/emulator-support
```

For a connected Moto running VioletOS, the same importer can use Violet's
existing owner-enabled USB data-transfer transport. List available devices
and choose the actual handset port or location:

```sh
python3 /path/to/VioletOS/tools/locomo_usb_sync.py --list-devices
python3 tools/import-attachment.py /path/to/document.pdf \
  --violet-tools /path/to/VioletOS/tools \
  --usb-device 0x04100000
```

Use the location reported for the intended handset. The phone must be
unlocked with Developer USB access authorized by its owner. The importer
requires exactly one matching handset and uses the same bounded file and
digest-checked manifest as the emulator path.

Open the intended direct chat, permitted existing GroupV2 chat, or Note to Self,
select **+**, review the
filename and size, add an optional caption, then tap **Send file** to authorize
queueing. Selection alone does not contact Signal or queue a message. Remove
clears that import and the staging copy; the original host file is untouched.
The staging copy is plaintext in Violet's app data import area until selected
and sent or removed; it should be imported only on an authorized device.
Do not run concurrent imports; one staged file is supported.

Files may be up to 4 MiB, with at most four pending uploads. Transit encryption
uses independent random keys, Signal's size-bucket padding, AES-256-CBC,
HMAC-SHA256 and complete-ciphertext SHA-256. The protected outbox persists the
encrypted file before returning queue success. The authenticated Signal v4
upload-form API supplies CDN3 TUS authorization. The app validates the known
Signal HTTPS origin, does not redirect credentials, verifies the acknowledged
byte count, and only then commits the final pointer to the normal per-device
Signal ratchet outbox. Note to Self uses the existing sent-sync path; group
files reuse one uploaded pointer across freshly authenticated members. Group
membership is refreshed before upload, again before creating per-member
fanout, and before each delayed or retried member send. Retrying
an interrupted upload preserves the encrypted bytes; a new upload form may
leave an orphaned encrypted CDN object, but no recipient message is queued
until an upload is confirmed. A queued or failed file can be discarded before
its upload is confirmed. Retrying an uncertain recipient send remains
subject to the existing Signal outbox policy. The sender's protected local
media cache retains the file if space permits.

The feature supports direct and permitted GroupV2 files through the explicit
host import flow, CDN3 upload forms, and download/open of supported received formats.
Selecting existing files directly on the handset still requires a system file
picker or file-association integration. Live linked-device upload validation and larger
media/streaming support remain pending. Tests use synthetic recipients, a mocked CDN transport,
and genuine libsignal recipient encryption, without transmitting user data.

## Source pins and build

The optional background feature uses the existing Violet SDK system channel.
See [BACKGROUND.md](BACKGROUND.md) for the OS dependency and exercise steps.

The exact dependency revisions are in [DEPENDENCIES.json](DEPENDENCIES.json).
Prepare clean checkouts of libsignal and Rune and a local VioletOS repository
containing the pinned combined SDK revision and the reviewed Rune adapter
commit. The combined SDK includes the installer-authorized credential migration
API. Both reviewed commits are part of the local review series; distributing
the app requires their source to be reachable alongside the other pinned
dependencies.
From this repository, run the dependency
setup tool with their paths:

```sh
python3 tools/prepare-deps.py \
  --libsignal /path/to/libsignal \
  --rune /path/to/rune \
  --violet-repository /path/to/VioletOS
```

It rejects mismatched or modified tracked source and constructs the combined
Violet SDK by overlaying only the actual credential-vault SDK changes onto
the semantic SDK tree. The original local SDK's entire 69-file inventory and
Git object hashes matched this reconstruction. Generated dependency links and
SDK files are outside source control.

The pinned build uses Rust 1.99.1, Zig 0.15.2 and the AArch64 musl target, plus
Violet's cross-toolchain and pinned C++ runtime archives. Cargo runs offline
with locked dependency versions. A clean preparation needs the Cargo registry
and Git dependencies referenced by the lockfile, CMake, Ninja, Protobuf compiler
and libclang. Keep dependencies and caches outside the committed source.

Example host tests on an AArch64 macOS development host:

```sh
python3 tools/build.py --test --component live-app \
  --toolchain /path/to/rust-toolchain \
  --cargo-home /path/to/cargo-cache --target-dir /path/to/host-target \
  --libclang /path/to/clang/lib
```

Run the same command with `--component live-messages`, `rune-chat`,
`history-transfer` or `live-link` to exercise each component independently.

Example privacy-remapped guest build with the original validated Zig musl
C++ archives:

```sh
python3 tools/build.py --guest \
  --toolchain /path/to/rust-toolchain \
  --cargo-home /path/to/cargo-cache --target-dir /path/to/guest-target \
  --libclang /path/to/clang/lib \
  --violet-tools /path/to/VioletOS/tools \
  --stock /path/to/violet-cross-toolchain --zig /path/to/zig \
  --libcxx /path/to/libc++.a --libcxxabi /path/to/libc++abi.a \
  --libunwind /path/to/libunwind.a
```

Those three archives are the Zig 0.15.2 Linux-musl C++ runtime for
Cortex-A53, not macOS system archives. They can be obtained by compiling a
small C++ standard-library program with
`zig c++ -target aarch64-linux-musl -mcpu=cortex_a53 -O2 -fPIE -pie -static`
using an isolated Zig cache, then selecting the resulting target C++ archives
from that cache. Violet's own Rust-musl CRT and relocation seal are linked by
the build tool. The release tool validates the resulting ELF and rejects local
path leakage. Third-party notice review and an independent binary privacy
audit are also required before distribution.

## Release packaging

Collect applicable package license records from the pinned guest dependency
graph, review missing notices and any required attribution, and construct an
inspected bundle:

```sh
python3 tools/collect-notices.py --cargo /path/to/cargo --rustc /path/to/rustc \
  --cargo-home /path/to/cargo-cache --out /path/to/third-party-notices.zip

python3 tools/package.py \
  --binary /path/to/guest-target/aarch64-unknown-linux-musl/release/signal-violet-live \
  --violet-tools /path/to/VioletOS/tools --violet-license /path/to/VioletOS/LICENSE \
  --notices /path/to/reviewed-third-party-notices.zip --out /path/to/staging
```

The package contains a native `bin/signal` entry, the `net` capability, and
license notices. It produces `signal-aarch64.vbdl` and a digest-bound
`violet-install.json` fresh-install-only descriptor for the proposed native
Store release flow. The build and packaging tools stop at local artifacts.
The package tool refuses a third-party notice inventory with unresolved
registry or Git notice entries.
The reviewed supplemental notices and their exact package metadata, source
pins and SHA-256 values are in [notices/SOURCES.json](notices/SOURCES.json).
The collector verifies that each supplemental notice still applies to the
locked crate before including it.
The app source is AGPL-3.0-only; separately review the upstream libsignal,
Rune, OpenCode, VioletOS, font and transitive dependency terms and provide the
corresponding source and attribution with a distribution.

Use a fresh isolated host APPSTORE fixture to check stream install, integrity
and reboot behavior without opening any linked account:

```sh
python3 tools/verify-install.py --violet-repo /path/to/VioletOS \
  --bundle /path/to/staging/signal-aarch64.vbdl \
  --descriptor /path/to/staging/violet-install.json --rustc /path/to/rustc
```

Any live linking, media use, physical-device validation or release approval
is separate from the synthetic fixtures.
