# Authorized background messaging

Signal continues to receive envelopes and service its durable outbox while
behind another app only when Violet confirms an active, owner-approved
background session. The optional OS change introduces the
`background-session request|status|renew|stop` system command, and optionally
`status-locked` and `request-locked` for a separately approved locked-screen session. No SDK fork or
additional app capability is required. The app still declares and requests
ordinary network consent.

On a runtime without the command, the app hides its background control.
Foreground messaging and the app-bound vault remain supported.

A session is requested from the linked inbox. Violet presents a trusted
approval prompt, and the app drops its decrypted account, transport and Rune
controller while the prompt is unresolved. Once foreground again with an
approved session, the app opens its account through the normal foreground
vault and reconnects. On subsequent focus loss, the active session retains
only the existing messaging engine and transport, discarding the Rune view,
draft state, private projections and restored history. Inbound and outbox
commits go through the same encrypted MessageStore path. Incoming message
notifications contain generic activity text only.

The OS grants a ten-minute renewable watchdog window. An older runtime permits
only awake, unlocked execution. The newer runtime separately asks the owner
whether the current Signal process may retain its warmed messaging keys in
memory while locked. A healthy already-authorized process renews its own scope
every five minutes. The Storage credential latch closes at lock regardless of
scope, and new credential unwraps must wait for authenticated foreground access.
A locked-capable session can keep its existing transport across screen lock and
screen-off while CPU/network execution continues. Ordinary trusted overlays,
memory pressure, cable use, executable identity change, and network consent
loss revoke the session. Hidden locked-capable runtime control is limited to
lease status/renewal and generic activity notifications.

Other processes, expired sessions and revoked approvals cannot renew a lease.
A stopped, revoked or expired session has to be enabled again from the
foreground. Opening Signal again reuses a healthy transport if its session
remains active, otherwise it opens protected storage through the existing
foreground flow. No locked-boot credential access or background auto-relaunch
is granted.

## Local validation

The background runtime patch must be applied on a VioletOS source tree that
already includes the app-bound credential vault and stable semantic SDK.
Apply the runtime change using the normal local image build process. The
Signal source builds with its pinned SDK and dependencies as before.

A synthetic or separately authorized test installation can exercise these
cases.

1. Link through the foreground workflow, then enable Background sync. Deny
   once and verify no session is created. Enable again and approve the OS
   sheet; verify the inbox shows an active session.
2. Return Home and open another app. Leave Signal behind for more than 15
   seconds and past ten minutes while still awake and unlocked. Send a test
   message to the linked account from a controlled peer;
   verify the generic notification and the message on returning to Signal.
3. During a network interruption, queue a test send, return Home under an
   active session, restore connectivity, and verify that the same outbox item
   reaches the controlled peer. Reopen Signal and verify delivery state.
4. For the locked-capable scope, lock and verify the same process can receive
   and commit messages without new vault unwraps. Check that only a generic
   notification count is displayed. Unlock and restore the visible projection.
5. Repeat with Stop background sync, ordinary trusted overlays, watchdog
   expiry and network/cable revocation. Verify the hidden process is gone
   and no background vault unwrap succeeds. Lock and reboot to verify the
   warmed session is lost and protected storage still requires authentication.
6. Install on an older runtime. It should offer its existing awake-only
   scope if supported; otherwise the control should be absent and foreground
   messaging should operate as before.

The retained scope depends on a live process and network execution. Deep
hardware suspend/resume wakeups, background relaunch, and live group/media
validation still require their own integration work.
