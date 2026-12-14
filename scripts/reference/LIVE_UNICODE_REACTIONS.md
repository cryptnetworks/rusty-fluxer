# Live upstream Unicode reaction comparison

The reference uses Fluxer revision `59c8ccd2b5ea59df175581c3d1a70713b4d854fc`. The pinned HTTP controllers use the upstream test datastore with generated accounts, channel permissions and messages. Reaction dispatch enters the real upstream `GatewayService` and traverses NATS to the pinned Gleam Gateway. Three live `HELLO` / `IDENTIFY` / `READY` WebSocket sessions verify delivery.

## Run the reference

Use Windows PowerShell and an existing WSL distribution with Bash, Python 3, curl and a cached Gateway from the pinned source. The Gateway directory must already contain the built Erlang development applications under `build/dev/erlang` and the native `priv/gateway_nif.so`. Point the runner at an existing OTP 29.1.3 root, a disposable Windows checkout of the pinned revision with its locked dependencies installed, Node 26.8.1 and NATS 2.14.8. The runner uses the API dependencies' Vitest 5.1.2. It checks the revision and selected source files against the pin, compares the cached Gateway reaction dispatch sources and performs no builds or dependency installation.

```powershell
$reference = @{
    UpstreamCheckout = $pinnedUpstreamCheckout
    WindowsNode = $pinnedNodeExecutable
    NatsServer = $pinnedNatsExecutable
    WslGateway = $compiledPinnedGatewayDirectory
    WslOtp = $cachedOtp2913Directory
    WslDistribution = 'Ubuntu-24.04'
    Scratch = (Join-Path $env:TEMP ('fluxer-live-reactions-' + [guid]::NewGuid().ToString('N')))
    BrokerPort = 61570
}
& ./scripts/reference/run_live_unicode_reactions.ps1 @reference
```

Choose a free Windows broker port if `61570` is in use. `Scratch` must be a fresh directory on a Windows drive accessible through `/mnt` in WSL. The fixture API and Gateway use ephemeral loopback ports. A stdio bridge connects the two loopback namespaces without changing operating system or WSL settings. The runner removes its temporary test file from the reference checkout and stops its standalone NATS and Gateway processes. Scratch keeps the sanitized report and diagnostic logs for inspection.

## Evidence

- `publicAdd` records HTTP `204`, the `MESSAGE_REACTION_ADD` frame received by the authorized member, and the absence of the same frame for the originating socket and outsider.
- `privateAdd` records HTTP `204` and the private-channel `MESSAGE_REACTION_ADD` delivered to the owner. The ordinary guild member and outsider do not receive it.
- `publicRemove` records HTTP `204`, the `MESSAGE_REACTION_REMOVE` frame received by the authorized member, and the absence of the same frame for the originating socket and outsider.

`result.json` aliases synthetic identifiers. The test asserts the visible `member.user.id` and absence of `session_id` in the delivered frames. The report presents correlation exclusion and the checked actor as booleans and symbolic IDs. The controller-only Unicode reaction fixture covers the larger REST matrix. Full-stack persistence and stock browser behavior require their separate regressions.
