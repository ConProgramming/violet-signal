# Signal GroupV2 conversations

The native linked-device app now learns GroupV2 context from authenticated
incoming libsignal messages and authenticates group membership through
Signal's existing group service. It derives the group identifier with
libsignal's zkgroup implementation and retrieves the current encrypted group
title, timer and full member roster using a day-bound group auth credential.
Member identities are decrypted and checked as unique ACIs with known join
revisions. Pending invitees and banned members are never send destinations.

## Messaging behavior

- An incoming group context and the corresponding Signal protocol mutation
  are committed to the existing encrypted journal before acknowledgement.
  The group only appears as a conversation after authenticated service state
  establishes membership. A known current member must have joined by the
  message revision before text or regular attachment pointers become visible. If current state cannot
  verify an older sender or revision, the original encrypted envelope remains
  protected and unprojected. Decrypted text and attachment metadata are
  discarded when the current group service state refuses authorization. Legitimate historical messages from departed members require
  historical group-state verification.
- Group title, opaque identifier, member roster and waiting messages are
  encrypted with the existing local message key. Typed group records occupy
  tagged existing journal records, preserving the earlier journal schema.
  Group titles and sender names appear only in the normal private Rune UI,
  with generic semantic control labels and local opaque conversation IDs.
- Text and files are durably queued without guessing recipients. A fresh authenticated
  current roster fans out the same GroupContextV2 and timestamp through
  libsignal's independently encrypted per-device messages, using Signal's
  normal unicast group fallback. The recipient set excludes the linked
  account's own ACI. A single encrypted sent transcript goes to that
  account's other linked devices only after all member sends have been
  service-accepted. Inbound authenticated same-account transcripts use the
  same group processing path.
- A group file first uses the same bounded encrypted CDN3 upload queue as
  direct attachments. Membership is refreshed before upload. After an exact
  CDN acknowledgement, the protected journal atomically records one immutable
  pointer and a deferred group-media send, which obtains a fresh roster before
  creating any recipient entries. Group jobs reuse the same pointer and the
  standard per-member ratchet and linked-device sent transcript. Received
  group-media pointers are retained encrypted until authorized membership is
  verified; the existing download and media authentication pipeline opens them.
  Pending media send/receive tags preserve the existing encrypted text record
  formats. A rejected or interrupted pre-upload job requires explicit Retry or
  Discard, and a completed pointer whose fresh roster refuses sending requires
  a new explicit share. No new roster is selected after a partial fanout.
- A group message becomes Sent only after all member send jobs have been
  service-accepted. All members' receipt states must advance for aggregate
  Delivered or Read. Partial failure or uncertainty is visible. Exact
  ciphertext, session state and the attempted marker are committed before
  network transmission. Before a delayed or retried member send, the client
  refreshes membership and refuses a stale revision or removed recipient.
  It leaves previously attempted uncertain ciphertexts uncertain. It does
  not automatically re-fanout a partially sent message to a changed group.
- Group notification events contain no title, member or message data and are
  emitted only after freshly authenticated incoming messages become durable
  visible rows. A hidden session may consume the event without opening a UI
  projection. The current trusted background capability is a separate
  integration.

## Creating a group

From the inbox, choose **New → New group**, name the group (up to 64 UTF-8
bytes), select one to fifteen eligible contacts, and explicitly choose
**Create group**. Eligible contacts have an authenticated direct message with
a usable profile key in the encrypted journal. The creator is added as an
administrator alongside the selected full members. The app verifies current
profile credentials before contacting the group service.

The initial roster, title, group key and mutation marker are protected in the
existing encrypted journal. Once a mutation may have reached the service, the
app only verifies that same group via GET. Inbox Refresh resumes verification
without issuing a duplicate creation request. A matching authenticated initial
group state is required before the conversation and member update jobs are
committed. Synthetic cryptographic, transport, recovery and Rune interaction
tests cover this flow; real service creation and cross-client delivery await an
authorized account check.

The current implementation supports text and regular authenticated media in
existing groups discovered through authenticated inbound content, and creation
of full-member groups. Pending invitations, invite/join workflows, membership
changes initiated by this client,
historical group-state import, stories, group calls, disappearing-group
handling, termination deletion semantics and the outbound sender-key
optimization remain separate features. Unsupported event types are retained
in protected storage. Current group credentials require the
authenticated account's PNI. Accounts that use the PNI-less credential salt
path need an additional provisioning integration. The unicast fallback
performs conservative roster authorization checks for each member submission
and is slower than sender-key multi-recipient delivery for large groups.

## Protocol provenance

Signal Desktop official source revision
`2ad75a9dd52da7ff64b042232400183c406ed4a3` (AGPL-3.0):

- [Groups.proto](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/protos/Groups.proto)
  Group, Member and GroupResponse wire field numbers.
- [SignalService.proto](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/protos/SignalService.proto)
  DataMessage and GroupContextV2 wire field numbers.
- [Group credential fetch](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/ts/services/groupCredentialFetcher.preload.ts)
  Day-bound PNI credential acquisition and authenticated parameters.
- [WebAPI](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/ts/textsecure/WebAPI.preload.ts)
  Credential GET, group Basic authorization presentation and fixed v2 group
  storage service GET.
- [Group fallback send](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/ts/util/sendToGroup.preload.ts)
  Normal recipient fanout fallback when sender-key delivery is unavailable.
- [Signal group encryption helper](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/ts/util/zkgroup.node.ts)
  The official group cipher and padded attribute decryption.

The checked-in server parameter files are public zero-knowledge **verification
parameters** distributed in Signal's official configurations. They are not
an account key, credential, service password, group key or private server key.

| File | Official configuration field | SHA-256 including trailing newline |
|---|---|---|
| group-server-production.b64 | [config/production.json](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/config/production.json), serverPublicParams | 9adabb2856379c11f07469d2f8235d35af7a2681677674268a4299652b57c0af |
| group-server-staging.b64 | [config/default.json](https://github.com/signalapp/Signal-Desktop/blob/2ad75a9dd52da7ff64b042232400183c406ed4a3/config/default.json), serverPublicParams | 482f3518ce92db79da073d7bd1b30dded6fea255bc8ac186d18ae34881778941 |

The pinned libsignal implementation is
`8e12b1526f34313ca1d5a59dcea355e47caecde8`, including AGPL-3.0 zkgroup
and Signal protocol code. No linked account, real group identifier, actual
group key, live members or credentials are used in the tests.

Protocol-compatible source and synthetic crypto/storage tests are prepared.
An authorized isolated linked-device trial must still verify production
credential response, fixed storage origin, actual group routing,
acknowledgement, receipt/sync behavior and interaction on an installed
guest. No live group traffic is sent by these tests.
