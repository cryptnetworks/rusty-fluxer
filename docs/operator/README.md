# Rusty Fluxer operator and developer documentation

Rusty Fluxer is an independent port. **The published preview is not a full Fluxer instance.** Start by choosing the profile you actually have. A command that works with the local PostgreSQL candidate does not necessarily work with the image published for preview.

| I want to… | Start here |
| --- | --- |
| Check what I can install and what each profile exposes | [Install and first run](install.md) |
| Find a setting, its default, and whether it belongs to my profile | [Configuration reference](configuration.md) |
| Understand how the app fits together, where data goes, and how to back up or troubleshoot it | [Architecture and operations](operations.md) |
| See what HTTP, Gateway, admin, media, and voice clients can use | [Client and protocol reference](protocols.md) |
| Build it, verify a change, or see what still blocks release | [Compatibility and development](compatibility.md) |

## Profiles at a glance

| Profile | Entry point | State | What it is for |
| --- | --- | --- | --- |
| Published preview | Docker, Compose, or Helm | No application database | Live discovery and the pinned upstream OpenAPI document. An OpenAPI response does not mean its listed routes are implemented. |
| Disposable local auth | Native Rust binary or opt-in Helm profile, loopback only | One redb session file plus independently supplied account fixtures | Password sessions, current profile, session list/logout and selected Gateway behavior. No production accounts. |
| PostgreSQL candidate | Local build and isolated Compose or external PostgreSQL Helm configuration | Rust-specific PostgreSQL schemas; an optional private attachment volume | Browser onboarding via separately pinned stock assets, selected ordinary app workflows, and a private operator listener. Not a substitute for upstream in production. |
| Unpublished experiments | Individual test receipt only | Disposable and build-specific | A result in a voice, admin, migration, or other branch does not change the published preview or imply combined release coverage. |

The acceptance target is **100% of applicable behavior in the pinned Fluxer server and stock clients**, including the actual controls and available ways to invoke them. New upstream versions need a compatibility review. Do not publish an alpha, use migration directions on real data, or treat unsupported upstream deployments as supported based on these guides.

[Upstream operator documentation](https://docs.fluxer.com/operator/) and [upstream API documentation](https://docs.fluxer.com/) set the reference depth. Use the Rusty Fluxer pages for this port's settings and commands; upstream defaults are not interchangeable.
