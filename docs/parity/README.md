# Fluxer parity backlog

The acceptance target includes every supported way to reach a workflow in the stock clients. A route declaration, a similar screen, and a successful API call each cover different parts of that workflow. For opening a chat, record the actual element, accessible name, invocation, navigation, focus, unread state, and failure outcome for every applicable input and platform.

## Reference revisions

Core, the stock web renderer, Electron, and the operator admin client use Fluxer [`59c8ccd2b5ea59df175581c3d1a70713b4d854fc`](https://github.com/fluxerapp/fluxer/commit/59c8ccd2b5ea59df175581c3d1a70713b4d854fc). The last verified stock web artifact is `2026.1211.2433`. Flutter Mobile and Oxygen use [`97887fdfbeb6a05d357864ec2aabf9793b8f5932`](https://github.com/fluxerapp/flutter_client/commit/97887fdfbeb6a05d357864ec2aabf9793b8f5932), which pins core at [`d1e5d89460194b6fcf1dd1b4d2f01c19a7e5a212`](https://github.com/fluxerapp/fluxer/tree/d1e5d89460194b6fcf1dd1b4d2f01c19a7e5a212). Record which server revision each stock client actually used. A changed baseline requires a compatibility review for every added, changed or removed workflow.

| Inventory | Scope |
| --- | --- |
| [Foundations](FOUNDATIONS.md) | First run, password and account recovery, administration, shell navigation, links, and platform-independent accessibility expectations |
| [Messaging](MESSAGING.md) | Exact ways into chats, guilds, permission transitions, text and conversations |
| [User settings](SETTINGS.md) | Individual settings panes, control outcomes, and live versus pinned variants |
| [Operator admin](ADMIN.md) | The pinned sidebar, nested destinations, filters, actions, and live variants |
| [Media and delivery](MEDIA.md) | Attachments, media, voice, screen sharing, alerts and notifications |
| [Platforms](PLATFORMS.md) | Input and layout variants, accessibility, browser, Electron, Flutter mobile, and Oxygen |

## Evidence and acceptance

Use each ID for one independently testable outcome. Preserve IDs when moving or revising rows. Mark a removed upstream behavior in its row and link the reason. Assign a new ID to a newly discovered control, even when it reaches an endpoint already covered. Record a concrete precondition, action, expected outcome and denial or recovery case where the pinned client exposes one. Include application state and API or Gateway scope when it changes the result. An unsupported deployment or client remains an open row.

- **Client** evidence records the exact stock client build, platform and input mode, endpoint pair, and observed control, screen, focus and navigation outcomes. A recorded stock journey against only one server covers that server and setup. Require matched runs against the pinned reference and Rust for parity acceptance. Include screen-reader or touch results only when actually exercised.
- **Contract** evidence records differential HTTP, live Gateway, or persisted-state checks independently. Record a capture adapter as an adapter. A source trace identifies the expected behavior and where to test it.
- **Unverified** covers a missing side of a comparison, an unsupported entry, untested accessibility or input behavior, or a blocked environment. A passing basic journey does not close related rows by association. Earlier evidence from `c4929478` and preceding checkpoints carries forward only for the listed observations. [Prior verification](../../rust-port/PARITY.md)

For each journey keep the inputs synthetic, the services disposable, and the clients unchanged. Record initial and final URL, selected object, focus target and accessible label or state. Verify authority, persistence and invalidation separately. For pointer, context menu, keyboard and touch, check the variants defined by the pin. For UI regressions use the same active account with the same underlying permissions, notifications, locale, browser settings and viewport. Normalize generated IDs, timestamps and origins only where they do not determine the behavior being tested. Keep tokens, raw account data, and unredacted captures out of Git.

## Acceptance test manifest

Files in [`tests`](tests) join backlog row IDs to named acceptance case IDs. Each case specifies its platform and input mode, isolated fixture and role, starting screen, control, action, expected outcome, loading/empty/error/permission checks, and persistence or absence of writes. Use separate cases when a control behaves differently by modality, variant, role or option. For a state that cannot occur, record the source or runtime reason. [`tests/legacy.json`](tests/legacy.json) maps inherited rows to their starting specifications. `source-listed` requires decomposition into a concrete platform and modality before paired runtime acceptance.

`runner: null` means the case is specified. A named runner identifies code that exercises the mapped control. The evidence state tracks what has run independently. `historical` preserves scoped observations from earlier runs. `reference_only` and `candidate_only` describe single-side runs. `blocked` records a concrete prerequisite. `matched` requires successful pinned and Rust observations for the same case, with the same unchanged stock artifact and isolated fixture. The optional `live_observation` note records read-only reference observations and their limits. Keep these observations separate from synthetic runtime assertions and from [HTTP and Gateway evidence](../../rust-port/PARITY.md).

Set `matched` only after reviewing the sanitized output from both actual runs. Add a version 1 JSON report with LF line endings under `docs/parity/evidence/`, then record its relative `report` path, `sha256`, and exact `candidate_revision` under the case's `evidence` field. Include `case`, `case_sha256` (from `client_parity_gate.case_digest`), `platform`, `modality`, and `runner` in the report. Both `reference` and `candidate` records need `revision`, `client_source`, `client_build`, `client_sha256`, `environment`, the boolean fields `unchanged_stock`, `synthetic_isolated_fixture`, and `passed`, and `assertions` capturing `control`, `focus`, `route`, `visible`, `states`, and `side_effect`. Use the same normalized environment and artifact digests. Record meaningful observed values or the specific reason a state is inapplicable. Use `client_sha256` for the verified stock executable or renderer artifact. A version endpoint alone supplies a build label. Keep the raw logs in the disposable test environment until review.

[`reconciliation.json`](reconciliation.json) tracks completion of the source and stock-runtime inventory by group. Closure requires a checksummed report with the group's name, pinned baseline, source review, stock walkthrough, responsible reviewer and an empty unresolved list. A newly discovered control, missing variant, or unexplained platform difference keeps its group open.

## Client Control Reconciliation

Run this audit on the pinned core and before accepting a new upstream revision. It checks stable, unique row IDs, verifies local source and evidence links, compares static source keys and lists source leads without a literal selector or interactive-file link in the backlog. Review each lead. Add a row for a genuine unlisted workflow, associate an existing row for multiple renderings of the same control, or record why the source site is decorative or unreachable under the pinned configuration. Compare the source report to stock route walks, native context menus, command registries, accessibility trees, and feature-gated responsive screens. This manual step catches generated elements and alternate states that a lexical scan cannot classify. Review the same controls in the pinned mobile and Oxygen sources and in actual builds when they are available.

```powershell
python -B scripts/check_client_parity.py --candidate HEAD --report $clientControlReport
python -B -m unittest discover -s scripts -p 'test_client_parity_gate.py'
python -B scripts/check_client_parity.py --candidate HEAD --release
```

When an existing Flutter/Oxygen checkout is available, add `--flutter-checkout $flutterCheckout --flutter-candidate HEAD` to include its route, tap, key, focus and semantics review leads. The audit requires the pinned Flutter commit to be present in that checkout.

The standard audit exits successfully when the inventory and acceptance mappings are structurally valid. It reports unmatched cases and source review leads. `--release` exits 2 when a case lacks matched evidence for the tested runtime or an inventory group remains open. Invalid mappings or evidence exit 1 in either mode. The **Check stock client parity evidence** job requires `--release` on every pull request into `main` and before publishing from a push. It verifies the checked-out SHA is the event SHA and uses the pull request’s proposed merge tree, not the head branch alone. A scheduled audit remains inventory-only. The job fetches the exact pinned core commit from the public upstream repository if the commit is absent. Review a successful, non-skipped result for the current merge candidate; a pending, missing, or earlier result is not approval. This parity job does not replace the deployment and security release checks or set branch protection. If the evidence was committed after the tested runtime, `docs/parity/release.json` can specify `{"version": 1, "runtime_revision": "<full tested Git SHA>"}`. The gate verifies that this is an ancestor and the committed tree differs only under `docs/parity`. Runtime changes require another tested revision.

Review the open omissions and environment notes in each inventory. New Rust desktop or mobile clients and the installable PWA are separate project backlog work unless the pinned stock reference already supplies that capability on the stock platform.
