# Protected account upgrades

The current credential ABI in VioletOS draft #316 authenticates the owner,
canonical executable path, executable SHA-256, app origin and slot. The
Runtime obtains these from its own app record and trusted foreground state,
and Storage derives the wrap key within the open authenticated volume. An
app cannot select a previous digest or replace a key belonging to a different
owner. Signal relies on these properties for both account and message keys.
Changing an installed executable therefore changes its credential principal.

This release uses a paired `violet-install.json` descriptor with
`update_policy: "fresh-install-only"` and the exact VBDL SHA-256. The proposed
generic Store policy prevents an in-place Store replacement. It is a
distribution guard, rather than authority for credential migration.
Sideloading or other installers can still replace an app and strand its
protected data. The app's account-open operation fails closed if its wrapper
cannot be opened, and the recovery screen does not offer reset or relinking.
Reopening the original approved executable can recover access while the
encrypted state and wrapper remain intact.

## Local migration integration

The account and message stores now request a platform-authorized rewrap if the
current wrapper cannot be opened. They atomically replace the wrapper using
their existing file and directory synchronization path, then acknowledge only
a durably synchronized replacement. An interrupted acknowledgment is retried
on the next successful open. The encrypted journals and their data keys keep
the same format and contents.

The corresponding OS and Store updates must be present before using an
artifact with the `credential-migration` policy. The initial protected
release is registered by the genuine Store after checking its GitHub owner and
repository identities, release, immutable tag commit and bundle digest. Its
declared slots are `signal-account` and `signal-messages`. The platform
requires a later protected release to advance both the release ID and numeric
version and asks the owner to migrate its existing protected data before
committing the exact staged executable. Previous unproven sideloads remain
fail-closed because their publisher identity was never registered. The current
verified candidate still uses the original fresh-install-only policy; the new
policy requires combined native validation before a general release.

## Trusted migration boundary

An authenticated migration requires coordinated AppStore, Runtime, trusted
Display and Storage work before offering normal Signal updates.

1. The installer stages and fully validates an update; the trusted runtime
   resolves the canonical previous and next executable digests, persistent
   package identity, mounted origin, and the exact volume. A publisher/release
   provenance record must come from the installer and be checked independently
   of the incoming app. The filename, claimed owner, source digest and target
   digest are insufficient as app-provided authority.
2. Before replacement, trusted Display explicitly asks the owner to authorize
   migrating named app credential slots between those exact installed
   versions. Cancel, screen lock, loss of trusted focus and volume close deny
   the action. A download or package-install approval alone cannot authorize
   migration.
3. Storage records a bounded authenticated migration receipt on the current
   volume for the exact previous owner, origin, digest, allowed slots and
   expected next digest, tied to the committed installation generation. It
   is invalid for unrelated packages, arbitrary app origins or helpers.
4. Once the new canonical entry launches and is the active trusted
   foreground app, the Runtime resolves its own principal and the committed
   installer receipt. The new app supplies the old sealed blob and a slot,
   never a caller-selected old/new executable identity. Storage authenticates
   the current volume, receipt and slot, opens the original wrapped key with
   the old trusted binding and reseals inside Storage with the new trusted
   binding. The raw key does not cross the migration ABI.
5. Storage stores a per-slot migration result in an authenticated transaction.
   The new app atomically replaces its wrapper and acknowledges the installed
   result. A crash before acknowledgement can retrieve the same authenticated
   result without authorizing another slot, generation or source binding.
   Final receipt completion occurs only after all declared slots have been
   acknowledged. Neither an arbitrary downgrade nor an aborted install can
   activate the receipt.

The receipt must survive reboot with the app installation commit, account for
failed disk writes and prohibit replay after a different update or installation.
The existing Storage badge and unlock checks, and the Runtime checks before and
after credential operations, must apply to the new operation. If the installer
cannot supply authenticated previous and next principals, migration must remain
unavailable.

## Required verification

- Refuse a different owner, origin, target digest, previous digest, slot,
  executable helper, package generation, volume and modified receipt/blob.
- Refuse unapproved, canceled, covered, locked and background requests, and
  revoke authorization after a foreground transition.
- Preserve the original installation and wrappers on failure before commit.
- After committed upgrade, interrupt at each rewrap, wrapper write, rename,
  directory sync and receipt acknowledgement boundary, then recover exactly
  the same protected data after reboot.
- Reject replay from an unrelated update and any unapproved downgrade.
- Verify actual Store, direct installer and OTA paths. A receipt for one
  path must not authorize another origin or bypass the canonical entry check.

The app-side migration support depends on the installer-authorized OS receipt. Older operating systems without that support retain the same fail-closed behavior. Synthetic and isolated platform tests do not establish live-service compatibility or migrate any real account.
