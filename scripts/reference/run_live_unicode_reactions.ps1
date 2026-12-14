# SPDX-License-Identifier: AGPL-3.0-or-later
# Exercise the pinned API and Gateway with cached tools and disposable loopback data.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $UpstreamCheckout,
    [Parameter(Mandatory)] [string] $WindowsNode,
    [Parameter(Mandatory)] [string] $NatsServer,
    [Parameter(Mandatory)] [string] $WslGateway,
    [Parameter(Mandatory)] [string] $WslOtp,
    [Parameter(Mandatory)] [string] $Scratch,
    [string] $WslDistribution = 'Ubuntu-24.04',
    [ValidateRange(1024, 65535)] [int] $BrokerPort = 61570
)
$ErrorActionPreference = 'Stop'
$pin = '59c8ccd2b5ea59df175581c3d1a70713b4d854fc'
$checkout = (Get-Item -LiteralPath $UpstreamCheckout).FullName
$node = (Get-Item -LiteralPath $WindowsNode).FullName
$nats = (Get-Item -LiteralPath $NatsServer).FullName
$output = [IO.Path]::GetFullPath($Scratch)
if ($WslDistribution -notmatch '^[a-zA-Z0-9_.-]+$' -or $WslGateway[0] -ne '/' -or $WslOtp[0] -ne '/') {
    throw 'Use a named WSL distro and absolute cached Gateway and OTP paths.'
}
if ((git -C $checkout rev-parse HEAD) -ne $pin -or $LASTEXITCODE -ne 0) { throw 'Pinned upstream checkout differs.' }
$gatewaySources = @(
    'src/fluxer_gateway/guild/dispatch.gleam',
    'src/fluxer_gateway/guild/dispatch/broadcast.gleam',
    'src/fluxer_gateway/guild/dispatch/decorate.gleam',
    'src/fluxer_gateway/guild/dispatch/visibility.gleam'
)
$inputsToVerify = @(
    'pnpm-lock.yaml',
    'fluxer_api/src/api/channel/controllers/MessageInteractionController.ts',
    'fluxer_api/src/api/channel/services/interaction/MessageReactionService.ts',
    'fluxer_api/src/api/test/mocks/RepositoryBackedMessageResponseDataService.ts',
    'fluxer_api/src/api/test/Setup.ts',
    'packages/schema/src/primitives/EmojiValidators.ts'
) + @($gatewaySources | ForEach-Object { "fluxer_gateway/$_" })
foreach ($sourcePath in $inputsToVerify) {
    $expected = git -C $checkout rev-parse "$($pin):$sourcePath"
    $actual = git -C $checkout hash-object "--path=$sourcePath" $sourcePath
    if ($LASTEXITCODE -ne 0 -or $actual -ne $expected) { throw "Pinned source differs at $sourcePath." }
}
if ((& $node --version) -cne 'v26.8.1' -or $LASTEXITCODE -ne 0) { throw 'Use pinned Node 26.8.1.' }
if ((& $nats --version) -notmatch 'v2\.14\.8$' -or $LASTEXITCODE -ne 0) { throw 'Use pinned NATS 2.14.8.' }
if ((Test-Path -LiteralPath $output) -or -not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($output)) -PathType Container)) {
    throw 'Use a fresh scratch directory with an existing parent.'
}
if (Get-NetTCPConnection -LocalPort $BrokerPort -State Listen -ErrorAction SilentlyContinue) {
    throw 'The selected Windows broker port is already in use.'
}
$reference = Join-Path $PSScriptRoot 'RunReferenceLiveUnicodeReactions.test.ts'
$inserted = Join-Path $checkout 'fluxer_api/src/api/test/RunReferenceLiveUnicodeReactions.test.ts'
if (Test-Path -LiteralPath $inserted) { throw 'The test destination already exists.' }

function Convert-ToWslPath([string] $Path) {
    $converted = wsl.exe -d $WslDistribution --exec wslpath -u $Path
    if ($LASTEXITCODE -ne 0 -or $converted -notmatch '^/mnt/[a-z]/') { throw 'Expected an ordinary WSL-mounted Windows path.' }
    $converted
}

$checkoutWsl = Convert-ToWslPath $checkout
$outputWsl = Convert-ToWslPath $output
if ((wsl.exe -d $WslDistribution --exec cat "$WslOtp/releases/29/OTP_VERSION") -cne '29.1.3' -or $LASTEXITCODE -ne 0) {
    throw 'Use pinned OTP 29.1.3.'
}
foreach ($sourcePath in $gatewaySources) {
    wsl.exe -d $WslDistribution --exec cmp -s "$checkoutWsl/fluxer_gateway/$sourcePath" "$WslGateway/$sourcePath"
    if ($LASTEXITCODE -ne 0) { throw "Cached Gateway source differs at $sourcePath." }
}
$null = New-Item -ItemType Directory -Path $output
$helper = @'
import asyncio
import base64
import json
import sys

async def main():
    links = {}
    count = 0
    output = asyncio.Lock()

    async def emit(record):
        async with output:
            sys.stdout.buffer.write((json.dumps(record, separators=(",", ":")) + "\n").encode("ascii"))
            sys.stdout.buffer.flush()

    async def serve(reader, writer, lane):
        nonlocal count
        if len(links) >= 30:
            writer.close()
            return
        count += 1
        link = str(count)
        links[link] = writer
        await emit({"op": "open", "id": link, "lane": lane})
        try:
            while chunk := await reader.read(16384):
                await emit({"op": "data", "id": link, "payload": base64.b64encode(chunk).decode("ascii")})
        finally:
            links.pop(link, None)
            writer.close()
            await emit({"op": "close", "id": link})

    servers = [
        await asyncio.start_server(lambda r,w,c=lane: serve(r,w,c), "127.0.0.1", 0)
        for lane in ("http", "nats")
    ]
    reader = asyncio.StreamReader(limit=65536)
    loop = asyncio.get_running_loop()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    await emit({"op":"ready","ports":[s.sockets[0].getsockname()[1] for s in servers]})
    while line := await reader.readline():
        record = json.loads(line)
        writer = links.get(record.get("id"))
        if not writer:
            continue
        if record["op"] == "data":
            try:
                writer.write(base64.b64decode(record["payload"], validate=True))
                await writer.drain()
            except ConnectionError:
                writer.close()
        elif record["op"] == "close":
            writer.close()
    for server in servers:
        server.close()
    for writer in links.values():
        writer.close()

if __name__ == "__main__":
    asyncio.run(main())
'@
[IO.File]::WriteAllText((Join-Path $output 'loopback-mux.py'), $helper.Replace([Environment]::NewLine, [string][char]10))
$helper = @'
import os
import selectors
import socket
import sys

port = int(sys.argv[1])
if not 1024 <= port <= 65535:
    raise SystemExit("Expected a fixture loopback port")
with socket.create_connection(("127.0.0.1", port), 3) as conn, selectors.DefaultSelector() as ready:
    conn.settimeout(None)
    ready.register(0, selectors.EVENT_READ, "inbound")
    ready.register(conn, selectors.EVENT_READ, "outbound")
    open_remote = True
    while open_remote:
        for key, _ in ready.select(45):
            if key.data == "inbound":
                data = os.read(0, 16384)
                if data:
                    conn.sendall(data)
                else:
                    conn.shutdown(socket.SHUT_WR)
                    ready.unregister(0)
            else:
                data = conn.recv(16384)
                if not data:
                    open_remote = False
                    break
                pending = memoryview(data)
                while pending:
                    wrote = os.write(1, pending)
                    pending = pending[wrote:]
'@
[IO.File]::WriteAllText((Join-Path $output 'loopback-connect.py'), $helper.Replace([Environment]::NewLine, [string][char]10))
$helper = @'
#!/bin/bash
set -euo pipefail
umask 077
api_port="$1"
broker_port="$2"
gateway="$3"
otp="$4"
checkout="$5"
work=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$api_port:$broker_port" in *[!0-9:]*) echo 'Expected decimal fixture ports' >&2; exit 2;; esac
test "$api_port" -ge 1024 && test "$api_port" -le 65535
test "$broker_port" -ge 1024 && test "$broker_port" -le 65535
test -f "$gateway/priv/gateway_nif.so"
test -f "$gateway/build/dev/erlang/fluxer_gateway/ebin/fluxer_gateway.app"
test -x "$otp/bin/erl"
gateway_pid=''
cleanup() {
  if [ -n "$gateway_pid" ]; then kill "$gateway_pid" 2>/dev/null || true; wait "$gateway_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
rpc="$api_port"
nats="$broker_port"
curl --noproxy '*' -fsS --max-time 4 "http://127.0.0.1:$rpc/.well-known/fluxer" >/dev/null
token=$(sed -n "s/.*FLUXER_GATEWAY_RPC_AUTH_TOKEN: '\([^']*\)'.*/\1/p" "$checkout/fluxer_api/src/api/test/Setup.ts")
test -n "$token"
cd "$gateway"
env -i PATH='/usr/bin:/bin' LC_ALL=C.UTF-8 XDG_CACHE_HOME="$work/cache" \
  ERL_EPMD_ADDRESS=127.0.0.1 ERL_FLAGS='+S 2:2 +SDcpu 1 +SDio 1' \
  FLUXER_GATEWAY_BIND_HOST=127.0.0.1 FLUXER_GATEWAY_PORT=0 FLUXER_GATEWAY_STATUS_PORT=0 \
  FLUXER_GATEWAY_CLUSTER_ENABLED=false FLUXER_GATEWAY_PUSH_ENABLED=false \
  FLUXER_GATEWAY_NATS_RPC_ENABLED=true \
  FLUXER_INTERNAL_API_ENDPOINT="http://127.0.0.1:$rpc" \
  FLUXER_GATEWAY_API_RPC_ENDPOINT="http://127.0.0.1:$rpc/internal/rpc" \
  FLUXER_GATEWAY_RPC_AUTH_TOKEN="$token" \
  FLUXER_GATEWAY_MEDIA_PROXY_ENDPOINT=http://127.0.0.1:1 FLUXER_GATEWAY_STATIC_CDN_ENDPOINT=http://127.0.0.1:1 \
  FLUXER_NATS_URL="nats://127.0.0.1:$nats" \
  "$otp/bin/erl" -noshell -pa build/dev/erlang/*/ebin -kernel logger_level warning -eval '
  {ok, _} = application:ensure_all_started(fluxer_gateway),
  {ok, Port} = fluxer_gateway@app@http:bound_port(),
  io:format("GATEWAY_PORT ~B~n", [Port]),
  receive stop -> ok after 140000 -> ok end,
  halt(0).
' &
gateway_pid=$!
for attempt in $(seq 1 600); do
  if [ -e "$work/gateway.stop" ]; then exit 0; fi
  if ! kill -0 "$gateway_pid" 2>/dev/null; then wait "$gateway_pid"; exit 0; fi
  sleep 0.2
done
exit 124
'@
[IO.File]::WriteAllText((Join-Path $output 'run-pinned-gateway-mux.sh'), $helper.Replace([Environment]::NewLine, [string][char]10))
$referenceHash = (Get-FileHash -LiteralPath $reference).Hash
$environment = [ordered]@{}
foreach ($item in (Get-ChildItem Env: | Where-Object Name -like 'FLUXER_*')) {
    $environment[$item.Name] = $item.Value
    Remove-Item -LiteralPath ('Env:' + $item.Name)
}
$previousNoProxy = $env:NO_PROXY
$server = $null
$copied = $false
$storage = Join-Path $output 'nats-data'
try {
    Copy-Item -LiteralPath $reference -Destination $inserted
    $copied = $true
    $argsForBroker = @('-a', '127.0.0.1', '-p', [string]$BrokerPort, '-js', '-sd', ('"' + $storage + '"'))
    $server = Start-Process -FilePath $nats -ArgumentList $argsForBroker -WindowStyle Hidden -PassThru -RedirectStandardError "$output/nats.err" -RedirectStandardOutput "$output/nats.out"
    $ready = $false
    for ($attempt = 0; $attempt -lt 35; $attempt++) {
        if ($server.HasExited) { throw 'Disposable broker stopped before it bound.' }
        $binding = Get-NetTCPConnection -LocalPort $BrokerPort -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $server.Id
        if ($binding -and @($binding | Where-Object LocalAddress -ne '127.0.0.1').Count) { throw 'Unexpected broker interface.' }
        if ($binding) { $ready = $true; break }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) { throw 'Disposable loopback broker did not bind.' }
    $broker = "nats://127.0.0.1:$BrokerPort"
    $env:FLUXER_REFERENCE_NATS_URL = $broker
    $env:FLUXER_NATS_URL = $broker
    $env:FLUXER_NATS_CORE_URL = $broker
    $env:FLUXER_NATS_JETSTREAM_URL = $broker
    $env:FLUXER_ADMIN_SSO_ISSUER = 'https://127.0.0.1:1/admin-sso'
    $env:FLUXER_LIVE_REACTION_RESULT = Join-Path $output 'result.json'
    $env:FLUXER_LIVE_REACTION_LAUNCHER = "$outputWsl/run-pinned-gateway-mux.sh"
    $env:FLUXER_LIVE_REACTION_WSL_DISTRIBUTION = $WslDistribution
    $env:FLUXER_LIVE_REACTION_WSL_GATEWAY = $WslGateway
    $env:FLUXER_LIVE_REACTION_WSL_OTP = $WslOtp
    $env:FLUXER_LIVE_REACTION_WSL_CHECKOUT = $checkoutWsl
    $env:NO_PROXY = '127.0.0.1,localhost'
    Push-Location -LiteralPath (Join-Path $checkout 'fluxer_api')
    try {
        & $node node_modules/vitest/vitest.mjs run src/api/test/RunReferenceLiveUnicodeReactions.test.ts --project api --maxWorkers 1 --reporter default *> "$output/vitest.log"
        $result = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($result -ne 0) { throw "Pinned socket verifier failed. Inspect the disposable logs in $output." }
    if (-not (Test-Path -LiteralPath (Join-Path $output 'result.json') -PathType Leaf)) { throw 'Pinned socket report is missing.' }
    "Sanitized pinned socket report retained in $output."
} finally {
    if ($server -and -not $server.HasExited) {
        Stop-Process -InputObject $server
        $server.WaitForExit(5000) | Out-Null
    }
    if ($copied -and (Get-FileHash -LiteralPath $inserted).Hash -eq $referenceHash) { Remove-Item -LiteralPath $inserted }
    if (Test-Path -LiteralPath $storage) {
        $dir = Get-Item -LiteralPath $storage
        if ($dir.PSIsContainer -and $dir.FullName -ceq [IO.Path]::GetFullPath($storage) -and $dir.Parent.FullName -ceq $output -and
            -not ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            -not (Get-ChildItem -LiteralPath $dir.FullName -Recurse -Force -Attributes ReparsePoint)) {
            Remove-Item -LiteralPath $dir.FullName -Recurse -Force
        } else {
            Write-Warning 'An unexpected broker store was left for inspection.'
        }
    }
    foreach ($item in (Get-ChildItem Env: | Where-Object Name -like 'FLUXER_*')) {
        Remove-Item -LiteralPath ('Env:' + $item.Name)
    }
    foreach ($name in $environment.Keys) { Set-Item -LiteralPath ('Env:' + $name) -Value $environment[$name] }
    $env:NO_PROXY = $previousNoProxy
}
