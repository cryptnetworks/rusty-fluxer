# SPDX-License-Identifier: AGPL-3.0-or-later
# Prepare only a new, isolated PostgreSQL Compose project for ordinary guild checks.

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Bundle,
    [Parameter(Mandatory)] [ValidatePattern('^forge-rusty-(?:read|reaction)-[0-9a-f]{4,12}$')] [string] $Project,
    [ValidateRange(18300, 18999)] [int] $OperatorPort = 18361,
    [ValidateRange(18300, 18999)] [int] $WebPort = 18362,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,59}$')] [string] $DockerContext = 'desktop-linux'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

$root = Get-Item -LiteralPath $Bundle
Assert ($root.PSIsContainer -and -not ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Use a dedicated ordinary fixture bundle directory.'
$privateDirectory = Get-Item -LiteralPath (Join-Path $root.FullName 'private')
Assert ($privateDirectory.PSIsContainer -and -not ($privateDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Expected the bundle preparation tool to create the private directory.'
if (-not $IsWindows) {
    $mode = [int][IO.File]::GetUnixFileMode($privateDirectory.FullName)
    Assert (($mode -band 63) -eq 0) 'The bundle private directory must deny group and other access.'
}

$operatorOrigin = "http://127.0.0.1:$OperatorPort"
$web = "http://127.0.0.1:$WebPort"
$api = "$web/api/v1"
$lock = Get-Content -LiteralPath (Join-Path $root.FullName 'artifact-lock.json') -Raw | ConvertFrom-Json -AsHashtable
Assert ($OperatorPort -ne $WebPort -and $lock['project'] -ceq $Project -and $lock['operator_origin'] -ceq $operatorOrigin -and
    $lock['web_origin'] -ceq $web) 'Project and both distinct loopback ports must match the prepared disposable bundle.'

$paths = Join-Path $root.FullName 'compose.paths'
$wrapper = Join-Path $root.FullName 'deploy/postgres/localhost-candidate.ps1'
$wrapArgs = @{Project = $Project; InputsFile = $paths; DockerContext = $DockerContext}
$compose = @('--context', $DockerContext, 'compose', '--env-file', $paths, '--project-name', $Project)
foreach ($file in @('deploy/postgres/compose.yaml', 'scripts/reference/browser_lab/compose.postgres.yaml',
        'deploy/postgres/compose.attachments.yaml', 'compose.pin.yaml')) {
    $compose += @('--file', (Join-Path $root.FullName $file))
}
$engine = docker context inspect $DockerContext --format '{{.Endpoints.docker.Host}}'
Assert ($LASTEXITCODE -eq 0 -and $engine -match '^(?:npipe:////\./pipe/|unix:///)') 'Select a Docker context using a local engine socket.'
# Reuse the standalone wrapper's image, port, origin and Docker-label validation.
& $wrapper @wrapArgs -Action Status | Out-Null
$database = docker @compose ps -q postgres
Assert ($LASTEXITCODE -eq 0 -and [string]$database -match '^[0-9a-f]{12,64}$') 'Expected one running disposable database service.'
$databaseIdentity = docker --context $DockerContext inspect '--format' '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Health.Status}}' $database
Assert ($LASTEXITCODE -eq 0 -and $databaseIdentity -ceq "$Project|postgres|healthy") 'Database does not have the expected disposable project label and health.'

function Invoke-Psql([string] $Sql) {
    $result = docker @compose exec -T -u postgres postgres psql --no-psqlrc -U bootstrap -d rusty_fluxer -qAt -v ON_ERROR_STOP=1 -c $Sql
    Assert ($LASTEXITCODE -eq 0) 'Disposable PostgreSQL assertion or membership insert failed.'
    $result
}

function Invoke-FixtureApi([string] $Method, [string] $Route, [int] $Status, [string] $Token, $Body) {
    $request = @{Method = $Method; Uri = $api + $Route; Headers = @{Accept = 'application/json'};
        NoProxy = $true; MaximumRedirection = 0; TimeoutSec = 10; SkipHttpErrorCheck = $true}
    if ($Token) { $request['Headers']['Authorization'] = $Token }
    if ($null -ne $Body) {
        $request['ContentType'] = 'application/json'
        $request['Body'] = ConvertTo-Json -InputObject $Body -Depth 10 -Compress
    }
    try { $result = Invoke-WebRequest @request }
    catch { throw "Could not reach the disposable API for $Method $Route." }
    Assert ($result.StatusCode -eq $Status) "Disposable $Method $Route returned HTTP $($result.StatusCode) instead of $Status."
    if ($result.Content -and $result.Headers['Content-Type'] -match 'application/json') {
        ConvertFrom-Json -InputObject $result.Content -AsHashtable -NoEnumerate
    }
}

$catalog = Invoke-Psql @'
SELECT (SELECT count(*) FROM rusty.rusty_fluxer_operator_owner),
       (SELECT count(*) FROM rusty.rusty_fluxer_ordinary_accounts),
       (SELECT count(*) FROM rusty.rusty_fluxer_guilds),
       (SELECT count(*) FROM rusty.rusty_fluxer_message_rows),
       (SELECT count(*) FROM rusty.rusty_fluxer_read_states);
'@
Assert ($catalog -cin @('0|0|0|0|0', '1|0|0|0|0')) 'Refusing to seed a catalog that already contains ordinary accounts, guilds, messages or read positions.'
$discovery = Invoke-RestMethod -Uri "$web/.well-known/fluxer" -NoProxy -MaximumRedirection 0 -TimeoutSec 10
Assert ($discovery.endpoints.webapp -ceq $web -and $discovery.endpoints.api_client -ceq "$web/api" -and
    $discovery.endpoints.gateway -ceq "ws://127.0.0.1:$WebPort/gateway" -and
    $discovery.app_public.setup.admin_url -ceq "$operatorOrigin/admin/login" -and
    $discovery.app_public.setup.configured -eq ($catalog.StartsWith('1|'))) 'Live discovery does not match the disposable Compose deployment and bootstrap state.'

$fixture = Join-Path $privateDirectory.FullName 'read-state-fixture'
Assert (-not (Test-Path -LiteralPath $fixture)) 'Use a new empty fixture deployment directory.'
[void](New-Item -ItemType Directory -Path $fixture)
if (-not $IsWindows) {
    [IO.File]::SetUnixFileMode($fixture, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute')
}

function Write-PrivateFile([string] $Name, [string] $Contents) {
    $target = Join-Path $fixture $Name
    $stream = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $encoded = [Text.Encoding]::UTF8.GetBytes($Contents)
        try { $stream.Write($encoded, 0, $encoded.Length) }
        finally { [Array]::Clear($encoded) }
    } finally { $stream.Dispose() }
    if (-not $IsWindows) { [IO.File]::SetUnixFileMode($target, [IO.UnixFileMode]'UserRead, UserWrite') }
    $target
}

function New-Password {
    $bytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(24)
    try { [Convert]::ToBase64String($bytes) }
    finally { [Array]::Clear($bytes) }
}

if ($catalog.StartsWith('0|')) {
    $operatorPasswordFile = Write-PrivateFile 'operator.password' (New-Password)
    & $wrapper @wrapArgs -Action Bootstrap -Username 'fixture_operator' -PasswordFile $operatorPasswordFile | Out-Null
}

$accounts = [ordered]@{}
foreach ($role in @('owner', 'reader', 'outsider')) {
    $username = 'fixture_ack_' + $role
    $password = New-Password
    $filename = $role + '.password'
    $passwordFile = Write-PrivateFile $filename $password
    $browserRole = if ($role -ceq 'owner') { 'author' } else { $role }
    $null = Write-PrivateFile ($browserRole + '-browser.json') (ConvertTo-Json -InputObject @{login = $username; password = $password})
    $password = $null
    & $wrapper @wrapArgs -Action CreateUser -Username $username -PasswordFile $passwordFile | Out-Null
    $accounts[$role] = [ordered]@{username = $username; password_file = $filename}
}

function Assert-Id($Id, [string] $Name) {
    Assert ($Id -is [string] -and $Id -cmatch '^[1-9][0-9]{0,18}$') "Missing or invalid synthetic $Name ID."
}

$tokens = @{}
try {
    foreach ($role in $accounts.Keys) {
        $account = $accounts[$role]
        $password = [IO.File]::ReadAllText((Join-Path $fixture $account['password_file']))
        try {
            $signedIn = Invoke-FixtureApi 'POST' '/auth/login' 200 '' @{login = $account['username']; password = $password}
        } finally { $password = $null }
        Assert ($signedIn['token'] -is [string] -and $signedIn['token'].Length -le 128) 'A synthetic account session did not start.'
        Assert-Id $signedIn['user_id'] $role
        $account['id'] = $signedIn['user_id']
        $tokens[$role] = $signedIn['token']
        $signedIn = $null
    }
    $owner = $accounts['owner']['id']
    $reader = $accounts['reader']['id']
    $outsider = $accounts['outsider']['id']
    Assert (@($owner, $reader, $outsider | Sort-Object -Unique).Count -eq 3) 'The three synthetic identities must differ.'

    $community = Invoke-FixtureApi 'POST' '/guilds' 200 $tokens['owner'] @{name = 'Disposable Read State'; icon = $null}
    $guild = $community['id']
    $channel = $community['system_channel_id']
    Assert-Id $guild 'guild'
    Assert-Id $channel 'general channel'
    Assert ($community['owner_id'] -ceq $owner) 'Unexpected owner on the newly created disposable guild.'

    # No ordinary join endpoint ships in this candidate yet. Seed one member from the familiar
    # role-free production row while only the isolated application and relay are paused.
    docker @compose stop web rusty-fluxer | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'Could not stop only the synthetic candidate and relay.'
    try {
        $membershipSql = @"
INSERT INTO rusty.rusty_fluxer_guild_members (guild_id, account_id, wire)
SELECT guild_id, $reader, wire
FROM rusty.rusty_fluxer_guild_members
WHERE guild_id = $guild AND account_id = $owner
  AND (SELECT count(*) FROM rusty.rusty_fluxer_ordinary_accounts) = 3
  AND (SELECT count(*) FROM rusty.rusty_fluxer_guilds) = 1
  AND (SELECT count(*) FROM rusty.rusty_fluxer_guild_members) = 1
  AND EXISTS (SELECT FROM rusty.rusty_fluxer_ordinary_accounts
              WHERE account_id = $reader AND username = 'fixture_ack_reader')
RETURNING account_id;
"@
        $enrolled = Invoke-Psql $membershipSql
        Assert ($enrolled -ceq $reader) 'Exactly one intended disposable reader must be enrolled.'
    } finally {
        & $wrapper @wrapArgs -Action Start | Out-Null
    }

    $readerMember = Invoke-FixtureApi 'GET' "/guilds/$guild/members/@me" 200 $tokens['reader'] $null
    Assert ($readerMember['user']['id'] -ceq $reader -and $readerMember['roles'].Count -eq 0) 'The reader must be an ordinary guild member.'
    $outsiderGuilds = Invoke-FixtureApi 'GET' '/users/@me/guilds' 200 $tokens['outsider'] $null
    Assert ($outsiderGuilds -is [array] -and $outsiderGuilds.Count -eq 0) 'The outsider must remain outside the test guild.'

    $adjacent = Invoke-FixtureApi 'POST' "/guilds/$guild/channels" 200 $tokens['owner'] @{type = 0; name = 'also-public'}
    $hidden = Invoke-FixtureApi 'POST' "/guilds/$guild/channels" 200 $tokens['owner'] @{
        type = 0; name = 'read-state-private';
        permission_overwrites = @(@{id = $guild; type = 0; allow = '0'; deny = '1024'})
    }
    $adjacentId = $adjacent['id']
    $hiddenId = $hidden['id']
    Assert-Id $adjacentId 'adjacent channel'
    Assert-Id $hiddenId 'hidden channel'
    $null = Invoke-FixtureApi 'GET' "/channels/$adjacentId" 200 $tokens['reader'] $null
    $null = Invoke-FixtureApi 'GET' "/channels/$hiddenId" 404 $tokens['reader'] $null

    # Ordinary sends require one real Gateway sign-in. Pass the synthetic token
    # over stdin and reuse the same JSON socket exercised by the regression probe.
    $identifyOwner = @'
import sys
from contextlib import closing
sys.path.insert(0, sys.argv[3])
from compare_guild_messaging import Socket
with closing(Socket(sys.argv[1])) as socket:
    ready = socket.identify(sys.stdin.readline().strip())
    if ready["d"]["user"]["id"] != sys.argv[2]:
        raise SystemExit("Unexpected disposable author READY identity")
'@
    $gateway = "ws://127.0.0.1:$WebPort/gateway?v=1&encoding=json"
    $tokens['owner'] | python -B -c $identifyOwner $gateway $owner $PSScriptRoot
    Assert ($LASTEXITCODE -eq 0) 'The disposable author could not complete Gateway READY.'

    function Send-FixtureMessage([string] $Target, [string] $Content) {
        $sent = Invoke-FixtureApi 'POST' "/channels/$Target/messages" 200 $tokens['owner'] @{content = $Content}
        Assert-Id $sent['id'] 'message'
        Assert ($sent['channel_id'] -ceq $Target -and $sent['content'] -ceq $Content -and $sent['author']['id'] -ceq $owner) 'Fixture message differs from the ordinary send.'
        $sent
    }

    $previous = Send-FixtureMessage $channel 'Synthetic earlier read state message'
    Start-Sleep -Milliseconds 35
    $newest = Send-FixtureMessage $channel 'Synthetic newest unread message'
    Assert ([long]$newest['id'] -gt [long]$previous['id'] -and $newest['timestamp'] -cne $previous['timestamp']) 'Browser fixture messages need distinct ordered timestamps.'
    $nextRoom = Send-FixtureMessage $adjacentId 'Synthetic adjacent channel message'
    $privateRoom = Send-FixtureMessage $hiddenId 'Synthetic hidden channel message'
    $history = Invoke-FixtureApi 'GET' "/channels/$channel/messages" 200 $tokens['reader'] $null
    Assert ($history -is [array] -and $history.Count -eq 2 -and $history[0]['id'] -ceq $newest['id'] -and
        $history[1]['id'] -ceq $previous['id']) 'Exactly two ordered fixture messages must be visible to the reader.'

    $marked = Invoke-FixtureApi 'POST' '/read-states/ack' 200 $tokens['reader'] @{
        read_states = @(@{channel_id = $channel; message_id = $previous['id']})
    }
    $position = @($marked['read_states'])
    Assert ($position.Count -eq 1 -and $position[0]['id'] -ceq $channel -and
        $position[0]['last_message_id'] -ceq $previous['id'] -and $position[0]['mention_count'] -eq 0 -and
        $position[0]['version'] -ceq '0') 'The fixture reader did not persist the earlier ordinary read position.'

    $seed = [ordered]@{
        guild = $guild; channel = $channel; before = $previous['id']; message = $newest['id']
        adjacent_channel = $adjacentId; adjacent_message = $nextRoom['id']
        hidden_channel = $hiddenId; hidden_message = $privateRoom['id']
        reader_id = $reader; author_id = $owner; outsider_id = $outsider
    }
    $null = Write-PrivateFile 'credentials.json' (ConvertTo-Json -InputObject $accounts -Depth 5)
    $null = Write-PrivateFile 'seed.json' (ConvertTo-Json -InputObject $seed -Depth 5)
    [pscustomobject]@{
        Project = $Project; WebOrigin = $web; FixtureDirectory = $fixture
        SeedFile = (Join-Path $fixture 'seed.json'); Seeded = $true
    }
} finally {
    foreach ($token in $tokens.Values) {
        try { $null = Invoke-FixtureApi 'POST' '/auth/logout' 204 $token $null }
        catch { Write-Warning 'A disposable seeding session could not be revoked.' }
    }
    $tokens.Clear()
}
