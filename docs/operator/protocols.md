# Client and protocol reference

For a specific build, use the [preview release guide](../../rust-port/RELEASE.md), [local PostgreSQL guide](../../deploy/postgres/README.md), and [tested behavior matrix](../../rust-port/PARITY.md) together. The upstream protocol documentation is a useful reference, not a declaration of Rusty Fluxer compatibility.

## HTTP and discovery

| Surface | What is supported or tested | Important limit |
| --- | --- | --- |
| Discovery | The preview implements GET and HEAD on `/.well-known/fluxer` and `/v1/.well-known/fluxer`, including cache validation and discovery preflight. | Advertised endpoints come from the configured document; test them separately. |
| OpenAPI | GET `/openapi.json` and `/v1/openapi.json` return the pinned upstream public specification. | Unimplemented upstream endpoints can appear in the document. |
| Password sign-in and sessions | Disposable auth and the PostgreSQL candidate have scoped password sign-in and session behavior. Use the [native runbook](../../rust-port/README.md#compare-authenticated-http-requests) for routes, private fixture, and paired tests. | A stock client still needs a compatible renderer, origin, auth mode and exact tested backend. External identity providers, passkeys and all client/session variants are not established. |
| Account, guild, channel and messaging | PostgreSQL candidate supports selected user and permissioned guild/channel paths, text history, scoped search, and consented one-to-one text DMs. | Not the complete guild, moderation, bot/integration or messaging API. See the [Messaging backlog](../parity/MESSAGING.md). |
| Errors, limits, localization and client variants | Tested outcomes are recorded at the route and browser-control level. | Do not copy upstream response/rate-limit defaults or infer cross-client parity. |
| Storage readiness | Candidate loopback GET `/_health/storage`; use alongside discovery. | Not a test of renderer compatibility, every storage object, or voice health. |

Use synthetic accounts in standalone comparisons. Do not reuse an owner token, publish an imported profile, or use a real guild to fill the acceptance matrix.

## Gateway and clients

The disposable loopback Gateway supports JSON and zstd streaming, heartbeat, scoped live events and single-process resume with bounded replay. On this profile a detached session can be resumed for 60 seconds; process restart loses replay. Use the [live Gateway comparison](../../rust-port/README.md#compare-live-gateway-sign-in) and check each client and event against its pinned test and permissions.

A working WebSocket, a matching HTTP response, or a visually similar pane are distinct results. Stock web, Electron, Flutter and Oxygen have separate build/platform evidence. See [client compatibility requirements](../parity/PLATFORMS.md) and [chat controls](../parity/MESSAGING.md). The current preview does not distribute the stock renderer or native client downloads.

## Admin and setup

The PostgreSQL profile exposes an optional **separate, private** operator UI. See [first run](../../deploy/postgres/LOCALHOST.md#complete-first-run-setup-in-the-browser) and [operator and database setup](../../deploy/postgres/README.md#run-a-clean-instance). A clean database has no default admin. Completing first run does not grant ordinary users operator privileges. Administrator controls, authentication and audit behavior must be checked individually under the appropriate role; see the [admin inventory](../parity/ADMIN.md). Do not use upstream admin API reference as a claim that every action exists in this port.

## Media, voice and integrations

- **Attachments:** The opt-in PostgreSQL filesystem profile has documented authenticated upload/download, supported formats and limits, plus bounded previews. It does not claim upstream S3 or presigned-upload parity. See the [attachment profile](../../deploy/postgres/README.md#enable-the-private-attachment-volume).
- **Voice and video:** No media server is installed by the standard profiles above. Isolated voice work is not a supported voice installation, a TURN/WAN validation, video acceptance, or proof of end-to-end encryption. Track native voice, networking and streaming requirements in [the media inventory](../parity/MEDIA.md).
- **Integrations and delivery:** A development or backlog entry does not establish support for federation, Discord bridges, external identity, push or SMTP. Verify each runtime and deployment path before documenting it as usable.
