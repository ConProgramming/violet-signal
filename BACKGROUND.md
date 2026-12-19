# Authorized background messaging

Signal continues to receive envelopes and service its durable outbox while
behind another app only when Violet confirms an active, owner-approved
background session. The optional OS change introduces the
`background-session request|status|renew|stop` system command. No SDK fork or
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

The OS grants a ten-minute watchdog window while the device is awake and
unlocked. A healthy already-authorized Signal process renews this window
every five minutes using a fresh trusted activity check. Other processes,
expired sessions and revoked approvals cannot renew it. The OS revokes and
destroys hidden session processes when locking,
sleeping, under memory pressure, on trusted overlay, or on identity/permission
loss. It does not permit a background vault open. A stopped, revoked or expired
session has to be enabled again from the foreground. Opening Signal again
reuses a healthy transport if its session remains active, otherwise it opens
protected storage through the existing foreground flow.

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
4. Repeat with Stop background sync, screen lock, device sleep, trusted
   overlay and watchdog expiry (prevent the app from renewing on a synthetic
   test runtime). Verify the hidden process is gone and no background
   vault unwrap succeeds. Unlock, relaunch and check the protected state.
5. Install on an older runtime. The control should be absent and foreground
   messaging should operate as before.

Locked-screen reception, suspend/resume wakeups and background relaunch are
outside this session feature. These require dedicated OS transport,
notification and credential-lifetime design before Signal can use them.
