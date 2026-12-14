param(
    [Parameter(Mandatory)] [string] $Project,
    [Parameter(Mandatory)] [string] $InputsFile,
    [Parameter(Mandatory)] [string] $Username,
    [string] $PasswordFile,
    [switch] $OrdinaryAccount
)

$ErrorActionPreference = 'Stop'
if ($Project -notmatch '^[a-z0-9][a-z0-9_-]{0,36}$') {
    throw 'Use a valid Compose project name.'
}
if ($OrdinaryAccount -and $Username -notmatch '^[a-zA-Z0-9_]{1,32}$') {
    throw 'Use an ordinary username with 1–32 ASCII letters, digits or underscores.'
}
if (!$OrdinaryAccount -and $Username -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$') {
    throw 'Use a valid 3–32 character operator username.'
}
$inputs = (Get-Item -LiteralPath $InputsFile -ErrorAction Stop).FullName
$compose = (Get-Item -LiteralPath (Join-Path $PSScriptRoot 'compose.yaml')).FullName
$arguments = @('compose', '--project-name', $Project, '--env-file', $inputs, '--file', $compose)
$volume = $Project + '-operator-temp-' + [Guid]::NewGuid().ToString('N')
$label = 'org.rusty-fluxer.operator-input=' + $volume
$containerFolder = '/var/lib/rusty-operator'
$privateMount = $volume + ':' + $containerFolder

if ($PasswordFile) {
    $password = [IO.File]::ReadAllText((Get-Item -LiteralPath $PasswordFile).FullName)
} else {
    $accountType = if ($OrdinaryAccount) { 'ordinary account' } else { 'first operator' }
    $secure = Read-Host "Choose the $accountType password" -AsSecureString
    $confirmation = Read-Host "Confirm the $accountType password" -AsSecureString
    $original = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    $repeat = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirmation)
    try {
        $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($original)
        if ($password -cne [Runtime.InteropServices.Marshal]::PtrToStringBSTR($repeat)) {
            throw 'Passwords did not match.'
        }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($original)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($repeat)
        $secure.Dispose()
        $confirmation.Dispose()
    }
}
if ($password.TrimEnd([char]13, [char]10).Length -lt 12) {
    throw 'Choose a password of at least 12 characters.'
}

docker volume create --label $label $volume | Out-Null
if ($LASTEXITCODE) { throw 'Could not provision the temporary operator input volume.' }
try {
    if ($OrdinaryAccount) {
        $command = 'exec /usr/local/bin/rusty-fluxer --ordinary-account create "$1" /var/lib/rusty-operator/password'
    } else {
        docker @arguments run --rm --no-deps --volume $privateMount migrate --operator-bootstrap issue "$containerFolder/token"
        if ($LASTEXITCODE) { throw 'Could not issue one-time operator setup.' }
        $command = 'exec /usr/local/bin/rusty-fluxer --operator-bootstrap consume "$1" /var/lib/rusty-operator/token /var/lib/rusty-operator/password'
    }
    $writeAndRun = 'umask 077; cat > /var/lib/rusty-operator/password && ' + $command
    $password | docker @arguments run --rm --no-deps -T --entrypoint /bin/sh --volume $privateMount migrate -c $writeAndRun _ $Username
    if ($LASTEXITCODE) { throw 'The account setup command did not complete.' }
} finally {
    $password = $null
    $owned = docker volume inspect $volume --format '{{index .Labels "org.rusty-fluxer.operator-input"}}' 2>$null
    if ($LASTEXITCODE -eq 0 -and $owned -eq $volume) {
        docker volume rm $volume | Out-Null
        if ($LASTEXITCODE) { Write-Warning "The temporary operator volume remains at $volume." }
    }
}
