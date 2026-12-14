# SPDX-License-Identifier: AGPL-3.0-or-later
param(
    [string]$TempRoot = [System.IO.Path]::GetTempPath()
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Drawing

function Read-BigEndian16([byte[]]$Bytes, [int]$Offset) {
    return ([int]$Bytes[$Offset] * 256 + $Bytes[$Offset + 1])
}

function Read-BigEndian32([byte[]]$Bytes, [int]$Offset) {
    return ([long]$Bytes[$Offset] * 16777216 + [long]$Bytes[$Offset + 1] * 65536 +
        [long]$Bytes[$Offset + 2] * 256 + $Bytes[$Offset + 3])
}

function Convert-PrivatePng([byte[]]$Bytes) {
    if ($Bytes.Length -lt 45 -or [BitConverter]::ToString($Bytes, 0, 8) -ne '89-50-4E-47-0D-0A-1A-0A') {
        throw 'The encoder did not return PNG.'
    }
    $allowed = @('IHDR', 'PLTE', 'IDAT', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'IEND')
    $chunks = [Collections.Generic.List[string]]::new()
    $output = [IO.MemoryStream]::new()
    try {
        $output.Write($Bytes, 0, 8)
        for ($offset = 8; $offset + 12 -le $Bytes.Length;) {
            $length = Read-BigEndian32 $Bytes $offset
            $end = $offset + $length + 12
            if ($end -gt $Bytes.Length) { throw 'The PNG has a truncated chunk.' }
            $kind = [Text.Encoding]::ASCII.GetString($Bytes, $offset + 4, 4)
            if ($allowed -ccontains $kind) {
                $chunks.Add($kind)
                $output.Write($Bytes, $offset, [int]($length + 12))
            } elseif ($kind -cne 'pHYs') {
                throw 'The PNG encoder emitted an unexpected supplemental chunk.'
            }
            # The encoder adds synthetic DPI as pHYs. Preserve only the allowed chunks and their CRCs.
            $offset = [int]$end
            if ($kind -ceq 'IEND') {
                if ($length -ne 0 -or $offset -ne $Bytes.Length -or
                    $chunks[0] -cne 'IHDR' -or -not $chunks.Contains('IDAT')) {
                    throw 'The PNG did not end in a complete IEND.'
                }
                return @{ Bytes = $output.ToArray(); Markers = $chunks.ToArray() }
            }
        }
        throw 'The PNG encoder output has no IEND.'
    } finally {
        $output.Dispose()
    }
}

function Confirm-BaselineJfif([byte[]]$Bytes, [int]$Width, [int]$Height) {
    if ($Bytes.Length -lt 4 -or $Bytes[0] -ne 255 -or $Bytes[1] -ne 216) {
        throw 'The encoder did not return JPEG.'
    }
    $markers = [Collections.Generic.List[string]]::new()
    $markers.Add('SOI')
    $names = @{ 192 = 'SOF0'; 196 = 'DHT'; 219 = 'DQT'; 221 = 'DRI'; 224 = 'APP0 JFIF'; 218 = 'SOS' }
    $offset = 2
    for ($segments = 0; $segments -lt 64 -and $offset + 4 -le $Bytes.Length; $segments++) {
        if ($Bytes[$offset] -ne 255) { throw 'The JPEG contains an invalid marker.' }
        $marker = [int]$Bytes[$offset + 1]
        $length = Read-BigEndian16 $Bytes ($offset + 2)
        $payload = $offset + 4
        $offset += 2 + $length
        if ($length -lt 2 -or $offset -gt $Bytes.Length -or -not $names.ContainsKey($marker)) {
            throw 'The JPEG contains unsupported metadata or a truncated marker.'
        }
        $markers.Add($names[$marker])
        if ($marker -eq 224) {
            if ($length -ne 16 -or [BitConverter]::ToString($Bytes, $payload, 5) -ne '4A-46-49-46-00' -or
                $Bytes[$offset - 2] -ne 0 -or $Bytes[$offset - 1] -ne 0) {
                throw 'The JPEG APP0 is not standard JFIF without an embedded thumbnail.'
            }
        } elseif ($marker -eq 192) {
            if ($length -ne 17 -or $Bytes[$payload] -ne 8 -or
                (Read-BigEndian16 $Bytes ($payload + 1)) -ne $Height -or
                (Read-BigEndian16 $Bytes ($payload + 3)) -ne $Width -or $Bytes[$payload + 5] -ne 3) {
                throw 'The JPEG frame is not an 8-bit baseline image at the expected dimensions.'
            }
        } elseif ($marker -eq 218) {
            break
        }
    }
    if ($markers[-1] -ne 'SOS' -or @($markers | Where-Object { $_ -eq 'SOF0' }).Count -ne 1 -or
        @($markers | Where-Object { $_ -eq 'APP0 JFIF' }).Count -ne 1) {
        throw 'Expected one JFIF header and one baseline frame before the scan.'
    }
    while ($offset + 1 -lt $Bytes.Length) {
        if ($Bytes[$offset++] -ne 255) { continue }
        while ($offset -lt $Bytes.Length -and $Bytes[$offset] -eq 255) { $offset++ }
        if ($offset -ge $Bytes.Length) { break }
        $marker = [int]$Bytes[$offset++]
        if ($marker -eq 0 -or ($marker -ge 208 -and $marker -le 215)) { continue }
        if ($marker -eq 217 -and $offset -eq $Bytes.Length) {
            $markers.Add('EOI')
            return ,$markers.ToArray()
        }
        throw 'The JPEG contains unsupported data after the first scan.'
    }
    throw 'The JPEG scan has no terminal EOI.'
}

function New-SyntheticImage([int]$Width, [int]$Height, [string]$Format) {
    $bitmap = [Drawing.Bitmap]::new($Width, $Height, [Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $encoded = [IO.MemoryStream]::new()
    try {
        $graphics.Clear([Drawing.Color]::FromArgb(28, 54, 99))
        $graphics.FillRectangle([Drawing.Brushes]::Orange, 0, 0, [int]($Width / 4), [int]($Height / 2))
        $graphics.FillRectangle([Drawing.Brushes]::Turquoise, [int]($Width / 3), [int]($Height / 4),
            [int]($Width / 3), [int]($Height / 2))
        $graphics.FillRectangle([Drawing.Brushes]::Ivory, [int]($Width * 0.75), [int]($Height / 2),
            [int]($Width / 4), [int]($Height / 2))
        if ($Format -eq 'png') {
            $bitmap.Save($encoded, [Drawing.Imaging.ImageFormat]::Png)
            return Convert-PrivatePng $encoded.ToArray()
        }
        $codec = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -EQ 'image/jpeg'
        $parameters = [Drawing.Imaging.EncoderParameters]::new(1)
        try {
            $parameters.Param[0] = [Drawing.Imaging.EncoderParameter]::new([Drawing.Imaging.Encoder]::Quality, [long]90)
            $bitmap.Save($encoded, $codec, $parameters)
        } finally {
            $parameters.Dispose()
        }
        $bytes = $encoded.ToArray()
        return @{ Bytes = $bytes; Markers = (Confirm-BaselineJfif $bytes $Width $Height) }
    } finally {
        $encoded.Dispose()
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

$temp = Get-Item -LiteralPath $TempRoot
if (-not $temp.PSIsContainer -or ($temp.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'TempRoot must be an existing local temporary directory.'
}
$directory = Join-Path $temp.FullName ('forge-rusty-image-fixtures-' + [Guid]::NewGuid().ToString('N'))
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$privateAcl = [Security.AccessControl.DirectorySecurity]::new()
$privateAcl.SetOwner($owner)
$privateAcl.SetAccessRuleProtection($true, $false)
$allowed = @($owner.Value, 'S-1-5-18', 'S-1-5-32-544')
foreach ($identity in $allowed) {
    $sid = [Security.Principal.SecurityIdentifier]::new($identity)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
    $privateAcl.AddAccessRule($rule)
}
$null = [IO.FileSystemAclExtensions]::CreateDirectory($privateAcl, $directory)
$actualAcl = Get-Acl -LiteralPath $directory
$extraAllowRules = @($actualAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
    Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed })
if (-not $actualAcl.AreAccessRulesProtected -or $extraAllowRules.Count -ne 0) {
    throw 'The operating environment did not retain the private ACL for the fixture directory.'
}
$fixtures = @(
    @{ Name = 'small.png'; Width = 64; Height = 40; Format = 'png' },
    @{ Name = 'small.jpg'; Width = 64; Height = 40; Format = 'jpeg' },
    @{ Name = 'fit-preview.png'; Width = 1280; Height = 800; Format = 'png' },
    @{ Name = 'over-edge.png'; Width = 2049; Height = 32; Format = 'png' }
)
$results = foreach ($fixture in $fixtures) {
    $image = New-SyntheticImage $fixture.Width $fixture.Height $fixture.Format
    $encoded = [IO.MemoryStream]::new($image.Bytes)
    try {
        $decoded = [Drawing.Bitmap]::new($encoded)
        try {
            if ($decoded.Width -ne $fixture.Width -or $decoded.Height -ne $fixture.Height) {
                throw 'The fixture dimensions did not round-trip through the decoder.'
            }
            $null = $decoded.GetPixel($decoded.Width - 1, $decoded.Height - 1)
        } finally {
            $decoded.Dispose()
        }
    } finally {
        $encoded.Dispose()
    }
    $path = Join-Path $directory $fixture.Name
    [IO.File]::WriteAllBytes($path, $image.Bytes)
    [pscustomobject]@{
        name = $fixture.Name
        bytes = $image.Bytes.Length
        width = $fixture.Width
        height = $fixture.Height
        sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        markers = $image.Markers
    }
}
$manifest = [pscustomobject]@{
    directory = $directory
    drawingAssembly = [Drawing.Bitmap].Assembly.GetName().Version.ToString()
    jpegQuality = 90
    fixtures = @($results)
}
$json = $manifest | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText((Join-Path $directory 'fixture-manifest.json'), $json + [Environment]::NewLine)
$json
