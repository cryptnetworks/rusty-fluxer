# Loopback browser lab

The Compose file and Node relay run the Rust port and the stock upstream renderer from one loopback URL. The lab's two services are the Rust app and the sidecar relay. Neither the pinned upstream monolith nor a remote API is a runtime dependency. This fixture is for disposable synthetic data.

Use a private directory outside the checkout. Place the Compose file at its root, the relay under `config/relay.cjs`, and the untouched pinned renderer under `web`. Capture `/login` and `/channels/@me` as `config/auth.html` and `config/index.html` from the pinned upstream same-origin app proxy with identity encoding. Verify the renderer files against their SHA-256 hashes as exported from `/opt/fluxer/current/app/static` in the pinned artifact. Keep the HTML shells separate from the untouched asset tree. The relay computes CSP hashes from the exact shells and streams assets locally.

Place disposable exports at `fixtures/accounts.json` and `fixtures/guilds.json` and a matching discovery file at `fixtures/discovery.json`. Set discovery's `webapp` to `http://127.0.0.1:18188`, `api` and `api_client` to that origin plus `/api`, and `gateway` to `ws://127.0.0.1:18188/gateway`. Keep the instance username-only with email, CAPTCHA and SSO disabled. Place plaintext sign-in instructions in a private host-only folder outside the mounts.

Tag a local native build from `fcbca7eb261dcbc6d8edc3dbcbd0c4c266654556` as `localhost/rusty-fluxer-web-lab:fcbca7eb`. Its image needs a `/var/lib/rusty-fluxer` directory with UID/GID 65532 and mode 0700 so Docker initializes the volume with the runtime identity. Use the upstream renderer at `59c8ccd2b5ea59df175581c3d1a70713b4d854fc`. The Compose file uses one published loopback port and both services share a network namespace. The Rust app itself listens on namespace loopback.

```powershell
docker --context desktop-linux compose --project-name rusty-fluxer-web-lab -f "$lab\compose.yaml" config
docker --context desktop-linux compose --project-name rusty-fluxer-web-lab -f "$lab\compose.yaml" up -d --wait
docker --context desktop-linux compose --project-name rusty-fluxer-web-lab -f "$lab\compose.yaml" stop
```

The running owner lab was verified with two fresh Chrome 158 profiles. They signed in, received zstd READY, opened the seeded guild channel, read and rendered history, and sent and received the same live message. Test sessions and profiles were cleaned up and the lab remained running. This profile uses embedded redb and represents the implemented local Rust slice.

## PostgreSQL browser check

Use a new disposable Compose project and the [PostgreSQL deployment inputs](../../../deploy/postgres/README.md). Use the unchanged renderer files and adapted HTML shells described above. Build the local non-root relay image from the pinned Node executable and Alpine runtime. The relay needs the Node standard library and runs without npm or its bundled dependencies.

```powershell
docker buildx build --platform linux/amd64 --load `
  -f scripts/reference/browser_lab/Dockerfile.relay `
  -t localhost/rusty-fluxer-stock-relay:24.24.0-alpine3.25-local scripts/reference/browser_lab

$env:RUSTY_FLUXER_STOCK_ASSETS = $assetDirectory
$env:RUSTY_FLUXER_STOCK_APP_SHELL = $appShell
$env:RUSTY_FLUXER_STOCK_AUTH_SHELL = $authShell
$env:RUSTY_FLUXER_WEB_PORT = '18215'
$webCompose = $compose + @('-f','scripts/reference/browser_lab/compose.postgres.yaml')
docker @webCompose config --quiet
docker @webCompose up --no-build -d --wait
```

Start from a renderer-compatible discovery export for the pinned revision. Set the API and Gateway URLs to the matching loopback relay origin with `/api` and `/gateway`, set the web app and static origin to the same relay, and set the admin URL to the private operator listener. Use username mode and closed self-registration. Complete operator setup and provision an ordinary account with the deployment helper. Once setup has completed, set the exported `app_public.setup.configured` to `true` and reload the Rust and web services so Rust reopens the persisted account directory. Publishing the relay is optional. Its overlay binds only the configured workstation loopback port. The relay shares the app network namespace to reach the Rust loopback API and Gateway and mounts only the static assets and two HTML shells read-only.

```powershell
docker @webCompose up --no-build -d --wait --force-recreate --no-deps rusty-fluxer web
```

The development PostgreSQL test used a fresh store and a real Chrome session to create a community and send a message with the pinned browser renderer. The ordinary-account and first-guild evidence is recorded separately from the original redb owner lab. [PostgreSQL verification](../../../rust-port/PARITY.md#first-guild-from-a-clean-application-catalog)

## Stock first-run setup

Use a new PostgreSQL localhost bundle with an unclaimed database, the pinned renderer and the browser setup listener. Create a private synthetic input file containing `username` and `password`. An email branch also needs an invented `email` on a `.test` domain. Use a copy of the bundle separate from any owner installation. The test creates an owner and writes settings.

```powershell
node scripts/reference/browser_lab/stock_setup_check.cjs --base http://127.0.0.1:18384 `
  --operator-port 18383 --credentials $fixture --branch username
```

Chrome issues the one-time token through the private operator page. A separate stock Chrome profile uses the token in the wizard. The test opens the resulting chat, signs in again in a new profile, and verifies the authenticated private operator panel. Token, password and recovery key material stay out of the output. Each profile is removed at exit.

Use `--registration open` when the disposable fixture needs to register additional ordinary accounts. Use `--phase enroll` on a fresh project to stop immediately after creating the owner. Restart the same database and use `--phase resume` to exercise the stock sign-in-to-finish path and the password proof prompt for the username recovery kit. Use `--phase sign-in` after restarting a completed project to verify the configured account and selected registration mode.

Use a separate clean project for each email branch. The `--phase identity` mode stops after the matching choice is saved, so it can verify the unique-username step separately from account setup. To check a relay enabled for a fictional test host, add `--host setup.fixture.test` and set the bundle's public discovery, API and Gateway origins consistently. Chrome resolves that host to `127.0.0.1` for the lifetime of its own disposable process.

## Stock desktop direct-message open, close and reopen

Use independent loopback deployments with the same unchanged renderer build, `/version.json`, coherent same-origin discovery, and live Gateway. Seed two ordinary synthetic friends, one visible one-to-one DM in both private channel directories, and a persisted ordinary message in that DM. Keep each target's fixture in a private JSON file outside the repository. Its `scope` is `disposable-stock-dm`, with decimal-string `channel` and `message` fields and `actor` and `peer` entries containing `login` and `password`. Optional account fields are `username`, `name` for a different rendered display name, and `tagged` for a stock tagged account. Set `actorUnread: true` when the seeded message is unread for the actor and has no mentions. The journey checks the initial indicator and automatic acknowledgement when that field is true.

Use the shared fixture preparation command on each deployment. Give it two private account files with `scope` set to `disposable-stock-open-chat-account` and an `account` object containing `login` and `password`. The accounts must be freshly registered or provisioned in unique-username mode and have no relationships or existing conversations. The preparer checks the accounts, sends and accepts an ordinary friend request, and opens one DM from both sides. It starts the peer's normal authenticated Gateway session before writing the first synthetic message, then records the actor's read position. It restores the peer's request preference and signs out both setup sessions. The resulting fixture covers an already-read message. Use a fresh account pair after an incomplete preparation because a request or conversation may already exist.

```powershell
python -B scripts/reference/prepare_open_chat_fixture.py --base $referenceWeb --actor $referenceActor --peer $referencePeer --output $referenceFixture
python -B scripts/reference/prepare_open_chat_fixture.py --base $candidateWeb --actor $candidateActor --peer $candidatePeer --output $candidateFixture
```

The Rust DM capture probe is also available for a separate three-account contract and replay comparison. Its fixture can supply the `channel` and `messages[1].id` for a browser journey if the two accounts still have a friendship and a directory entry. [DM capture probe](../check_direct_messages.py)

```powershell
node scripts/reference/browser_lab/stock_open_chat_check.cjs `
  --reference $referenceWeb --reference-fixture $referenceFixture `
  --candidate $candidateWeb --candidate-fixture $candidateFixture `
  --close-control sidebar --report $newReport
```

The run starts independent Chrome profiles for two actor sessions and one peer. It clicks the visible peer name inside the actual DM sidebar link, exercises Enter and Space, checks selection and focus, closes through the desktop X, then tries the actual Friends **Send message** button and the direct link. HTTP history and lifecycle events are checked alongside rendered behavior. The peer must keep its selected conversation throughout. The other actor session must see the row disappear and reappear through Gateway. Use `--phase open` to stop after the pointer, Enter, and Space checks. Use `--close-control context` in the lifecycle phase with a reset fixture to exercise the right-click **Close DM** item and confirmation. The lifecycle phase changes the synthetic actor's private directory. An explicitly unread fixture exercises the ordinary read acknowledgment regardless of phase. The runner revokes test sessions and removes its disposable browser profiles.

Use `--phase sidebar-lifecycle` with the prepared already-read fixture for the uninterrupted pointer journey. It clicks the selected sidebar X and then the accepted friend's **Send message** button without leaving the actor's profile. It checks trusted activation, native focus and the two buttons' tab order, paired directory events, authorized history, and the final selected read state. Fresh read-only Gateway snapshots from the other caller session verify the saved marker while the directory entry is absent and again after restoration. The actor's Chrome profile stays on the stock page throughout.

Use `--phase context-close --close-control context` with an open, selected DM for the confirmed secondary-pointer case. The real right click must open the named **Context menu**, while the original chat stays selected. Activate its **Close DM** item and verify the named dialog and its default primary-button focus before pressing the primary. The runner observes request start as well as completion and requires that the DELETE first starts after confirmation. It checks both caller removals, the Friends route, and the peer's unchanged view and authenticated history after reloading. The caller's directory remains closed at the end.

Use `--phase context-cancel --close-control context` with a separate already-read synthetic fixture for the pointer dismissal case. All three Chrome profiles dismiss the real recovery reminder and select the same conversation. The runner uses the actual **Cancel** button, samples the actor's focus at dismissal and after 250 and 750 ms, then requires all three selections to remain. It checks for close requests and directory events in each profile, reloads the peer to verify authenticated saved history, and reads the caller's saved position in a fresh read-only Gateway snapshot.

For a separate Friends opener check, reset the already generated fixture through the ordinary caller-only close. The reset verifies the exact synthetic conversation and original marker on both accounts before changing the caller's directory. Fresh stock profiles assert that the peer retains the conversation and that the caller's two sessions have no directory entry in READY.

```powershell
python -B scripts/reference/prepare_open_chat_fixture.py --base $referenceWeb --close-for-reopen $referenceFixture
python -B scripts/reference/prepare_open_chat_fixture.py --base $candidateWeb --close-for-reopen $candidateFixture
node scripts/reference/browser_lab/stock_open_chat_check.cjs `
  --reference $referenceWeb --reference-fixture $referenceFixture `
  --candidate $candidateWeb --candidate-fixture $candidateFixture --phase reopen --report $newReopenReport
```

Use username accounts without saved recovery kits for the reopen and lifecycle journeys. The stock fresh-profile **Save a recovery kit** reminder runs on a timer and focuses **Create recovery kit**. The test verifies that reminder and dismisses it through the actual **Not now** button in the caller and peer profiles before any chat controls are used. The reopen check requires the saved read position in both caller READY snapshots while the DM is closed. It observes active role and name at the trusted **Send message** click, first destination and first rendered history frame, and 250, 750 and 1,500 ms after history becomes visible. It also checks live caller-only Gateway delivery and authenticated history HTTP 200. The uninterrupted close-and-reopen journey has its own result.

Before reopening, use `python -B scripts/reference/check_closed_dm_ready.py --base $candidateWeb --fixture $candidateFixture --outsider $candidateOutsider` with a separately registered disposable ordinary username account. Supply its private account JSON in the same format as the actor and peer inputs. The probe verifies that closed-DM history remains authorized to both participants, the unrelated account receives the ordinary 404 and no READY marker, and all test sessions are revoked at the end.

Use `--phase direct` when both participants already have the conversation in their private directories. From Friends the stock page navigates directly to the fixture URL, then checks selection, authenticated history, the original rendered message and focus without issuing a directory or message write.

## Stock narrow DM touch and Back

Prepare the already-read synthetic fixture above. Add a second ordinary comparison peer with no existing relationships or private conversations. Use its disposable private scoped account file. The preparer writes one newer, distinct message through a normal Gateway-backed fixture session so the stock default list highlight can be distinguished from the tapped chat.

```powershell
python -B scripts/reference/prepare_narrow_dm_fixture.py --base $referenceWeb --fixture $referenceFixture --comparison $referenceComparison --output $referenceNarrow
python -B scripts/reference/prepare_narrow_dm_fixture.py --base $candidateWeb --fixture $candidateFixture --comparison $candidateComparison --output $candidateNarrow
node scripts/reference/browser_lab/stock_open_chat_check.cjs --reference $referenceWeb --reference-fixture $referenceNarrow `
  --candidate $candidateWeb --candidate-fixture $candidateNarrow --phase narrow-touch --report $newTouchReport
```

The runner sets a 390 × 844 CSS-pixel mobile viewport, device pixel ratio two and one emulated touch point before stock sign-in. It records trusted touch start, touch end and the browser's touch-generated click on the real peer name and **Back**. The saved message must be visible and the stock Messages list inert in the open conversation. Back must restore the list and its original highlight on the newer first row. The authorized preload is checked separately from the rendered result.

Use the same isolated fixture with `--phase narrow-long-press` to open and dismiss the narrow one-to-one action sheet. The runner holds the older visible peer name for 700 ms against the stock 500 ms threshold. It confirms the sheet is open before moving the held touch 24 CSS pixels horizontally and releasing. The post-open movement keeps this Chrome input sequence from treating release as a backdrop click. A separate trusted backdrop tap dismisses the sheet. The run compares its ordered actions and viewport-visible subset, actual focus, retained list selection and authenticated read-only directory and history checks while open and after dismissal.

Use open fixtures on both stacks for the confirmed-close journey. A successful run closes the older DM in each synthetic caller's directory. For a repeat, reopen that existing DM using the synthetic caller's normal Friends **Send message** action, or prepare separate fresh fixtures. Preserve the older message and execute within normal sign-in and signup limits.

```powershell
node scripts/reference/browser_lab/stock_open_chat_check.cjs --reference $referenceWeb --reference-fixture $referenceNarrow `
  --candidate $candidateWeb --candidate-fixture $candidateNarrow --phase narrow-confirm-close --close-control context `
  --timeout 60000 --report $newConfirmReport
```

The runner drags the stock sheet handle up to reveal **Close DM**, then taps the sheet button and the separate named confirmation. It checks focus and the absence of a close request or removal before confirmation. Two independently authenticated caller sessions must lose that row, and the peer must still render and reload the saved message. The initiating client stays on the Messages list with the newer row highlighted. The second caller and peer use wide Chrome profiles as witnesses. Authenticated history and fresh Gateway READY verify that the caller retains the original message and read position. This exercises the reachable unselected row in browser touch emulation.

Pass only one target and fixture to collect standalone evidence. A two-target run compares the normalized checkpoints and stock renderer version. A blocked or skipped run does not establish compatibility. Touch, mobile layout, installed client profiles, and automatic reopen from a new inbound message are separate coverage. The report keeps status codes, known control semantics and boolean observations, with credentials, account and channel IDs, and message contents retained only in the test process.

## Stock Direct messages rail, Friends tabs and Create DM cancellation

Use two independent disposable deployments on distinct `http://127.0.0.1` ports from 18300 to 18399. One runs pinned upstream Fluxer and one runs the Rust candidate on PostgreSQL. Serve the same verified, unchanged renderer build `2026.1211.2433` to both, with same-origin API and a working live Gateway. Save the exact renderer digest, browser version, and server revisions with the runtime evidence. Use fresh synthetic ordinary accounts with no other guilds, relationships or private channels. The fixture creator signs them in, creates one guild and an ordinary text message, and records the read position. It then signs out the two setup sessions. Each deployed instance and each private file should be independent of any owner instance.

Create separate account JSON files in a directory readable only by the operator. Both specify `scope` as `disposable-stock-chat-shell-account` and an `account` object containing the disposable `login` and `password`. Supply `username`, `name` or `tagged` if the stock sign-in and READY matcher needs them. On Unix the input files must be owner-only. On Windows restrict the directory's ACL before writing the inputs or outputs. Keep credentials and fixture files outside Git. A failed preparation can leave partial state in the disposable instance. Use a fresh fixture account and output path for a retry.

```powershell
python -B scripts/reference/prepare_chat_shell_fixture.py --base $referenceWeb --account $referenceAccount --output $referenceFixture
python -B scripts/reference/prepare_chat_shell_fixture.py --base $candidateWeb --account $candidateAccount --output $candidateFixture
node scripts/reference/browser_lab/stock_chat_shell_check.cjs `
  --reference $referenceWeb --reference-fixture $referenceFixture `
  --candidate $candidateWeb --candidate-fixture $candidateFixture --report $newReport
```

The browser starts from the visible synthetic guild message, uses the real **Direct messages** rail button, exercises pointer tab selection, and dispatches actual navigation key events for the roving Friends tabs. It opens **Create DM**, checks the stock dialog, and cancels back to Friends. The report compares normalized control, focus, selected-panel and route results and checks for chat or social writes. It also records the normal background preference request independently through safe field names and HTTP status. Opening a conversation from a recipient row remains the [separate selected-chat journey](#stock-desktop-direct-message-open-close-and-reopen). Empty, loading, error, permission and native variants are covered by [separate acceptance specifications](../../../docs/parity/MESSAGING.md) until run. A successful result on this script is scoped to its actual observations. It needs a reviewed as-tested report for the release manifest.

## Stock guild-channel selection and Settings panes

Reuse each side's private chat-shell fixture. To test the actual guild sidebar name, prepare another allowed ordinary text channel with its own persisted marker. The helper uses the synthetic actor's live Gateway session, verifies the pinned start marker and records both read positions before issuing its new local fixture. The stock test then requires a trusted pointer click on the visible name, a changed route and accessible selection, an authenticated uncached history request after the click, and the distinct visible message.

```powershell
python -B scripts/reference/prepare_guild_open_fixture.py --base $referenceWeb --shell-fixture $referenceShell --output $referenceGuild
python -B scripts/reference/prepare_guild_open_fixture.py --base $candidateWeb --shell-fixture $candidateShell --output $candidateGuild
node scripts/reference/browser_lab/stock_guild_open_check.cjs --reference $referenceWeb --reference-fixture $referenceGuild `
  --candidate $candidateWeb --candidate-fixture $candidateGuild --report $newGuildReport
```

Use the original private chat-shell fixtures for Settings navigation. The default opens all 13 mapped settings panes using their actual buttons. For narrow retries use `--panes` with a comma-separated named subset such as `account,privacy,appearance`. Connections and Applications include the actual authenticated list result. Completing one pane selection does not test its editable actions or the same controls on a native client. The scenario reports unexpected writes and failed background preference saves separately.

```powershell
node scripts/reference/browser_lab/stock_settings_panes_check.cjs --reference $referenceWeb --reference-fixture $referenceShell `
  --candidate $candidateWeb --candidate-fixture $candidateShell --report $newSettingsReport
```
