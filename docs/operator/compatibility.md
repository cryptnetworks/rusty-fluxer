# Compatibility and development

## What 100% means

The target is 100% of applicable functionality in the pinned Fluxer baseline, across backend behavior, admin, the rendered clients and their interaction paths. **The target is not met.** A broad stock workflow still does not pass if an applicable pane, clickable control, keyboard or touch path, permission state, or required persisted result is missing.

Start with the [paired-scenario acceptance manifest](../parity/README.md) and the [historical runtime evidence](../../rust-port/PARITY.md). Pin the upstream server, each client build, and the Rust candidate. For a case such as opening a chat, compare the selected object, input mode, route, focus, visible state, and side effects. Compare normal actions and the appropriate role boundary on identical synthetic scenarios. Test backend permissions and storage independently when a rendered check alone cannot establish them.

| State | Meaning in these guides |
| --- | --- |
| Published preview | Available in an exact preview artifact and documented in the release guide. |
| Verified in a candidate | Observed on the named exact candidate and its stated build, platform, mode, and test configuration. Not an availability guarantee for another profile. |
| Partial evidence | Source-only, unit or API-only check, a single side of the comparison, or a scoped match on a different version. |
| Open / unsupported | No paired evidence for that case or no reproducible supported workflow. Does not become supported when an upstream page or issue exists. |

Native and emulated architecture evidence, user-visible behavior and protocol evidence, and individual unit test counts must remain distinct. Review the [acceptance test rules](../parity/README.md#acceptance-test-manifest) before calling a case matched or changing the baseline.

## Upstream documentation coverage

| Upstream topic family | Rusty Fluxer documentation and boundary |
| --- | --- |
| Requirements, installation, supported platforms, building | [Install](install.md) and [development runbook](../../rust-port/README.md). Docker, Compose and Helm are the documented paths; systemd, rexctl, NAS, control panels and vendor-specific distributions remain unqualified. |
| Day-to-day operations, settings, tunnel/proxy, health, backup and recovery, upgrades | [Operations](operations.md), [configuration](configuration.md), and the profile-specific runbooks. Do not apply the upstream multi-instance, managed hosting or migration guarantees. |
| HTTP, authentication, events, Gateway, media, voice, admin and downloads | [Client and protocol reference](protocols.md) with exact acceptance links. Upstream client distribution and several feature families remain open. |
| Sign-in providers, email, store choices, delivery and other optional services | Only document an operator workflow after the exact profile supports it and can be reproduced. Record unsupported settings as gaps, not disabled features that can be toggled on. |
| Security, support and architecture | [Operations](operations.md), source-pinned [security verification](../../rust-port/SECURITY.md), and [project licensing](../../README.md#original-project-and-licensing). Upstream product policies and support channels are not inherited by this port. |

The [upstream self-hosting index](https://docs.fluxer.com/operator/pages/) and [upstream API index](https://docs.fluxer.com/) are coverage references, not interchangeable setup guides.

## Keep docs and behavior together

1. Link the issue or acceptance row before implementing a change. Reuse the existing guides and testing tools. Look for an existing setup or configuration page rather than writing a second procedure with competing defaults.
2. In the same issue PR, update the operator/client guide when commands, settings, defaults, supported behavior, persistence, port exposure, recoverability or limitations change. Describe the observed user-facing effect and exact profile. If no doc change is needed, say why in the PR.
3. Record the exact revision, selected fixture, platform, expected and observed behavior, and remaining limitations. Use synthetic data and no credentials in the documentation, screenshots or evidence.
4. Use the [documented development workflow](../../rust-port/DEVELOPMENT.md) with targeted local checks. The [security guide](../../rust-port/SECURITY.md#one-command-local-preflight) covers the local preflight. Check both required native image architectures and the release gate on the actual release candidate; an ordinary development PR does not open or weaken that gate.
5. For a behavior change, test the actual entry point and its normal and denied outcomes. For a docs-only change, check all changed links and examples against the intended profile, and say which commands were syntax-checked, read from an existing runbook, or actually executed. Never treat a rendered example as a deployment.
