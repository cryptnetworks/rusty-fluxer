# SPDX-License-Identifier: AGPL-3.0-or-later
# Operator commands for a local bundle with a named compose.pin.yaml.

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Start', 'Stop', 'Status', 'Bootstrap', 'CreateUser')] [string] $Action,
    [Parameter(Mandatory)] [ValidatePattern('^[a-z0-9][a-z0-9_-]{0,36}$')] [string] $Project,
    [Parameter(Mandatory)] [string] $InputsFile,
    [string] $Username,
    [string] $PasswordFile,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,59}$')] [string] $DockerContext = 'desktop-linux'
)

$ErrorActionPreference = 'Stop'
$runtimeServices = @('migrate', 'postgres', 'rusty-fluxer', 'web')
$bundle = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$inputs = Get-Item -LiteralPath $InputsFile
if ($inputs.PSIsContainer -or $inputs.Name -ne 'compose.paths' -or $inputs.DirectoryName -ne $bundle) {
    throw 'Pass the compose.paths file from this local bundle.'
}

$composeFiles = @(
    'deploy/postgres/compose.yaml'
    'scripts/reference/browser_lab/compose.postgres.yaml'
    'deploy/postgres/compose.attachments.yaml'
    'compose.pin.yaml'
) | ForEach-Object { (Get-Item -LiteralPath (Join-Path $bundle $_)).FullName }
$composeBase = @('--context', $DockerContext, 'compose', '--env-file', $inputs.FullName)
foreach ($path in $composeFiles) {
    $composeBase += @('--file', $path)
}

function Invoke-LocalCompose {
    docker @composeBase --project-name $Project @args
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose did not complete $Action for $Project." }
}

# Allow only the bundle's own named Compose file and its fully resolved binding.
# Keep the config off stdout because it contains local secret file references.
$definitionJson = docker @composeBase config --format json 2>$null
if ($LASTEXITCODE -ne 0) { throw 'The local Compose bundle did not resolve. Check its file paths and pinned image inputs.' }
$definition = $definitionJson -join [Environment]::NewLine | ConvertFrom-Json -AsHashtable
$services = $definition['services']
if ($definition['name'] -cne $Project -or
    ($services.Keys | Sort-Object) -join ',' -cne ($runtimeServices -join ',')) {
    throw 'The requested project and service set must match this named local bundle.'
}

$lock = Get-Content -LiteralPath (Join-Path $bundle 'artifact-lock.json') -Raw | ConvertFrom-Json -AsHashtable
$imageRoles = @{ 'rusty-fluxer' = 'backend'; migrate = 'backend'; postgres = 'database'; web = 'relay' }
if ($lock['project'] -cne $Project -or $lock['backend_revision'] -notmatch '^[0-9a-f]{40}$') {
    throw 'This bundle requires its original project and exact backend revision.'
}
foreach ($service in $runtimeServices) {
    $pin = $lock['images'][$imageRoles[$service]]
    if ($pin -notmatch '^localhost/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$' -or
        $services[$service]['image'] -cne $pin -or $services[$service]['pull_policy'] -cne 'never') {
        throw 'The resolved images must match the local digest pins for this bundle.'
    }
}

$boundPorts = @{}
foreach ($service in $runtimeServices) {
    foreach ($binding in $services[$service]['ports']) {
        $target = [string]$binding['target']
        $published = 0
        if ($service -ne 'rusty-fluxer' -or $binding['host_ip'] -ne '127.0.0.1' -or
            $binding['protocol'] -ne 'tcp' -or $target -notin @('8080', '8089') -or
            $boundPorts.ContainsKey($target) -or
            -not [int]::TryParse([string]$binding['published'], [ref]$published) -or
            $published -lt 1024 -or $published -gt 65535) {
            throw 'Only the loopback web and operator TCP listeners may be published by this bundle.'
        }
        $boundPorts[$target] = $published
    }
}
if ($boundPorts.Count -ne 2 -or $boundPorts['8080'] -eq $boundPorts['8089'] -or
    $definition['networks']['database']['internal'] -ne $true -or
    $services['web']['network_mode'] -ne 'service:rusty-fluxer') {
    throw 'The bundle requires distinct loopback ports, an internal database and the scoped stock relay.'
}

$web = "http://127.0.0.1:$($boundPorts['8080'])"
$admin = "http://127.0.0.1:$($boundPorts['8089'])"
$gateway = "ws://127.0.0.1:$($boundPorts['8080'])/gateway"
if ($lock['web_origin'] -cne $web -or $lock['operator_origin'] -cne $admin -or
    $services['web']['environment']['BROWSER_LAB_ORIGIN'] -cne $web -or
    $services['rusty-fluxer']['environment']['FLUXER_OPERATOR_ORIGIN'] -cne $admin -or
    $services['rusty-fluxer']['environment']['FLUXER_RUST_LISTEN'] -cne '127.0.0.1:8088') {
    throw 'Runtime origins must match the resolved loopback web and operator listeners.'
}

$discovery = Get-Item -LiteralPath $definition['configs']['discovery']['file']
$prefix = $bundle.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) +
    [IO.Path]::DirectorySeparatorChar
if ($discovery.PSIsContainer -or
    -not $discovery.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
    ($discovery.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The deployment discovery file must be a regular file in this local bundle.'
}
for ($directory = $discovery.Directory; $directory.FullName -ne $bundle; $directory = $directory.Parent) {
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The discovery file directory must stay within the local bundle.'
    }
}
$document = Get-Content -LiteralPath $discovery.FullName -Raw | ConvertFrom-Json -AsHashtable
$endpoints = $document['endpoints']
$setupState = $document['app_public']['setup']
if ($endpoints['webapp'] -cne $web -or $endpoints['gateway'] -cne $gateway -or
    $endpoints['api'] -cne "$web/api" -or $endpoints['api_client'] -cne "$web/api" -or
    $endpoints['api_public'] -cne "$web/api" -or $endpoints['admin'] -cne "$admin/admin" -or
    $setupState['admin_url'] -cne "$admin/admin/login" -or $setupState['configured'] -isnot [bool]) {
    throw 'Discovery must match the published local web, operator, API and Gateway URLs.'
}

$containers = @(docker --context $DockerContext ps -aq --filter "label=com.docker.compose.project=$Project")
if ($LASTEXITCODE -ne 0) { throw 'Could not check the local project identity.' }
foreach ($container in $containers) {
    $format = '{{index .Config.Labels "com.docker.compose.project.config_files"}}'
    $owner = docker --context $DockerContext inspect --format $format $container
    if ($LASTEXITCODE -ne 0 -or -not $owner) { throw 'A container has no matching local Compose provenance.' }
    $owners = @($owner -split ',' | ForEach-Object { [IO.Path]::GetFullPath($_) })
    if (($owners -join '|') -ne ($composeFiles -join '|')) {
        throw 'This project name is already in use by a different Compose bundle.'
    }
}
if ($containers.Count -eq 0 -and $Action -eq 'Start') {
    foreach ($kind in @('volume', 'network')) {
        $existing = docker --context $DockerContext $kind ls -q --filter "label=com.docker.compose.project=$Project"
        if ($LASTEXITCODE -ne 0 -or $existing) {
            throw 'This project name already has resources with no matching Compose containers.'
        }
    }
}

switch ($Action) {
    Start {
        Invoke-LocalCompose up -d --no-build --wait --wait-timeout 75
        return
    }
    Stop {
        Invoke-LocalCompose stop
        return
    }
    Status {
        Invoke-LocalCompose ps --all
        return
    }
}

if ($containers.Count -eq 0) { throw 'Start this local candidate before creating accounts.' }
if (-not $Username) { $Username = Read-Host 'Username' }
$setupArguments = @{ Project = $Project; InputsFile = $inputs.FullName; Username = $Username }
if ($PasswordFile) { $setupArguments['PasswordFile'] = $PasswordFile }
if ($Action -eq 'CreateUser') { $setupArguments['OrdinaryAccount'] = $true }
$helper = Join-Path $PSScriptRoot 'setup-operator.ps1'
$previousContext = $env:DOCKER_CONTEXT
try {
    $env:DOCKER_CONTEXT = $DockerContext
    & $helper @setupArguments
} finally {
    $env:DOCKER_CONTEXT = $previousContext
}

if ($Action -eq 'Bootstrap') {
    # Only the completed CLI bootstrap authorizes changing this UI discovery flag.
    $setupState['configured'] = $true
    $configured = $document | ConvertTo-Json -Depth 32
    $temporary = Join-Path $discovery.DirectoryName ('.discovery-' + [Guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::WriteAllText($temporary, $configured + [Environment]::NewLine)
        [IO.File]::Move($temporary, $discovery.FullName, $true)
    } finally {
        if (Test-Path -LiteralPath $temporary -PathType Leaf) {
            Remove-Item -LiteralPath $temporary
        }
    }
}
Invoke-LocalCompose up -d --no-deps --no-build --force-recreate --wait --wait-timeout 75 rusty-fluxer web
Write-Output "Open the operator console at $admin/admin/login"
Write-Output "Open the stock web client at $web/login"
