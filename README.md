# Rusty Fluxer

Rusty Fluxer is an incomplete Rust port of [Fluxer](https://github.com/fluxerapp/fluxer). The public preview is for local compatibility testing. It does not ship the Fluxer web renderer, desktop or mobile apps, or a usable guild and messaging server.

The container defaults to serving instance discovery and the pinned public OpenAPI document. An explicit loopback-only mode adds password sessions, the current-user profile, session listing and logout, and a native WebSocket Gateway for disposable guildless accounts. The Gateway supports JSON and zstd streaming, heartbeat, single-process resume, and bounded replay of own-presence events.

Start with the [operator and developer documentation](docs/operator/README.md) to choose a profile and find the settings, runbooks, and compatibility notes.

See the [preview release and deployment guide](rust-port/RELEASE.md), [local development runbook](rust-port/README.md), or [verified parity and gaps](rust-port/PARITY.md).

## Original project and licensing

The upstream source baseline is Fluxer commit [59c8ccd2b5ea59df175581c3d1a70713b4d854fc](https://github.com/fluxerapp/fluxer/commit/59c8ccd2b5ea59df175581c3d1a70713b4d854fc). Rusty Fluxer reuses upstream code, the OpenAPI document, and Fluxer's zstd Gateway codec. Fluxer Platform AB and the original contributors retain their copyright and applicable trademark rights. Rusty Fluxer is an independent project.

The code is licensed under [AGPL-3.0-or-later](LICENSE). Upstream artwork and third-party material retain their own notices and terms. The [original Fluxer README](UPSTREAM.md#license) records upstream attribution and licensing details.
