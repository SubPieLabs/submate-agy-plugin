# User-space installer for `submate-agy-plugin` (Windows PowerShell, NO admin privileges required).
# Enforces mandatory SHA-256 verification, dangerous-path protection, Tar-Slip/symlink pre-check,
# atomic staging swap, and Unicode-safe relative `submate-agy.cmd` shim.
param(
    [Parameter(Mandatory = $true)]
    [string]$BundlePath,
    [Parameter(Mandatory = $true)]
    [string]$ChecksumsPath,
    [string]$InstallDir = (Join-Path $env:USERPROFILE ".submate-agy-plugin")
)

$ErrorActionPreference = "Stop"

# 1. Verify Node.js >= 22.5.0
$nodeVerRaw = (& node -v 2>$null)
if (-not $nodeVerRaw) {
    throw "Node.js >= 22.5.0 is required but 'node' was not found on PATH."
}
$verParts = ($nodeVerRaw.TrimStart("v")).Split(".")
$major = [int]$verParts[0]
$minor = [int]$verParts[1]
if ($major -lt 22 -or ($major -eq 22 -and $minor -lt 5)) {
    throw "Node.js >= 22.5.0 is required (found $nodeVerRaw)."
}

# 2. Validate InstallDir against dangerous targets (root, $USERPROFILE, ., .., system/temp roots, non-empty unrelated dirs)
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw "Fail-closed: InstallDir must not be empty."
}
$trimmedRaw = $InstallDir.Trim()
if ($trimmedRaw -eq "." -or $trimmedRaw -eq ".." -or $trimmedRaw -eq "/" -or $trimmedRaw -eq "\") {
    throw "Fail-closed: refusing dangerous InstallDir '$InstallDir'."
}
$resolvedInstall = [System.IO.Path]::GetFullPath($trimmedRaw).TrimEnd("\", "/")
$pathRoot = [System.IO.Path]::GetPathRoot($resolvedInstall).TrimEnd("\", "/")
if ($resolvedInstall -ieq $pathRoot) {
    throw "Fail-closed: refusing drive root as InstallDir '$resolvedInstall'."
}

$forbiddenDirs = @(
    $env:USERPROFILE,
    $env:HOME,
    $env:SystemRoot,
    $env:ProgramFiles,
    ${env:ProgramFiles(x86)},
    $env:APPDATA,
    $env:LOCALAPPDATA,
    $env:TEMP,
    $env:TMP,
    (Get-Location).Path
) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object {
    [System.IO.Path]::GetFullPath($_).TrimEnd("\", "/")
}

foreach ($bad in $forbiddenDirs) {
    if ($resolvedInstall -ieq $bad) {
        throw "Fail-closed: refusing dangerous InstallDir '$resolvedInstall'."
    }
}
if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    $normHome = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd("\", "/")
    if ($normHome.StartsWith("$resolvedInstall\", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Fail-closed: refusing ancestor of USERPROFILE as InstallDir '$resolvedInstall'."
    }
}

# If target exists and is non-empty, refuse to overwrite unless it already belongs to submate-agy-plugin
if (Test-Path $resolvedInstall) {
    $existingItems = @(Get-ChildItem -Force -Path $resolvedInstall)
    if ($existingItems.Count -gt 0) {
        $markerEntry = Join-Path $resolvedInstall "bin\submate-agy.mjs"
        if (-not (Test-Path $markerEntry)) {
            throw "Fail-closed: refusing to overwrite non-empty unrelated directory '$resolvedInstall'."
        }
    }
}

# 3. Verify archive & checksum file exist and enforce fail-closed SHA-256 verification
if (-not (Test-Path -PathType Leaf $BundlePath)) { throw "Bundle not found: $BundlePath" }
if (-not (Test-Path -PathType Leaf $ChecksumsPath)) { throw "SHA256SUMS.txt not found: $ChecksumsPath" }

$bundleName = Split-Path -Leaf $BundlePath
$expectedLine = Get-Content $ChecksumsPath | Where-Object { $_ -match "^[0-9a-fA-F]{64}\s+\*?$([regex]::Escape($bundleName))$" } | Select-Object -First 1
if (-not $expectedLine) {
    throw "Fail-closed: no SHA-256 entry for '$bundleName' in $ChecksumsPath"
}
$expectedHash = ($expectedLine -split "\s+")[0].ToLowerInvariant()
$actualHash = (Get-FileHash -Path $BundlePath -Algorithm SHA256).Hash.ToLowerInvariant()

if ($actualHash -ne $expectedHash) {
    throw "Fail-closed: SHA-256 mismatch for $bundleName (expected $expectedHash, got $actualHash)"
}

# 4. Pre-extraction Tar-Slip & symlink/hardlink/special-file check
$tarVerbose = & tar -tvzf $BundlePath 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Fail-closed: unable to inspect archive entries in $BundlePath"
}
$tarNames = & tar -tzf $BundlePath 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Fail-closed: unable to list archive paths in $BundlePath"
}

foreach ($line in $tarVerbose) {
    $s = [string]$line
    if ([string]::IsNullOrWhiteSpace($s)) { continue }
    $typeChar = $s.Substring(0, 1)
    if ($typeChar -ne "-" -and $typeChar -ne "d") {
        throw "Fail-closed: archive contains disallowed entry type '$typeChar': $s"
    }
    if ($s -match "\s->\s" -or $s -match "\slink to\s") {
        throw "Fail-closed: archive contains symlink or hardlink entry: $s"
    }
}

foreach ($entry in $tarNames) {
    $p = ([string]$entry).Trim()
    if ([string]::IsNullOrWhiteSpace($p)) { continue }
    if ($p.StartsWith("/") -or $p.StartsWith("\") -or $p -match "^[A-Za-z]:" -or $p.Contains("\")) {
        throw "Fail-closed: archive contains absolute or backslash path '$p'"
    }
    $segments = $p.Split("/")
    if ($segments -contains "..") {
        throw "Fail-closed: archive contains path traversal entry '$p'"
    }
}

# 5. Extract into temporary sibling staging directory, verify entrypoint, write relative shim, then atomically swap
$parentDir = Split-Path -Parent $resolvedInstall
New-Item -ItemType Directory -Force -Path $parentDir | Out-Null

$randHex = [System.Guid]::NewGuid().ToString("N").Substring(0, 12)
$stagingDir = Join-Path $parentDir (".submate-agy-staging-$PID-$randHex")
$backupDir = Join-Path $parentDir (".submate-agy-backup-$PID-$randHex")

try {
    New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
    & tar -xzf $BundlePath -C $stagingDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to extract $BundlePath into staging directory"
    }

    $stagedEntry = Join-Path $stagingDir "bin\submate-agy.mjs"
    if (-not (Test-Path -PathType Leaf $stagedEntry)) {
        throw "Fail-closed: extracted archive is missing bin/submate-agy.mjs"
    }

    # Unicode-safe & injection-proof relative shim (never embeds $InstallDir!)
    $shimDir = Join-Path $stagingDir "shim"
    New-Item -ItemType Directory -Force -Path $shimDir | Out-Null
    $shimPath = Join-Path $shimDir "submate-agy.cmd"
    Set-Content -Path $shimPath -Encoding ASCII -Value "@echo off`r`nnode `"%~dp0..\bin\submate-agy.mjs`" %*`r`n"

    $hadExisting = Test-Path $resolvedInstall
    if ($hadExisting) {
        Move-Item -Path $resolvedInstall -Destination $backupDir
    }
    try {
        Move-Item -Path $stagingDir -Destination $resolvedInstall
    } catch {
        if ($hadExisting -and (Test-Path $backupDir) -and -not (Test-Path $resolvedInstall)) {
            Move-Item -Path $backupDir -Destination $resolvedInstall
        }
        throw
    }
    if (Test-Path $backupDir) {
        Remove-Item -Recurse -Force $backupDir
    }
} finally {
    if (Test-Path $stagingDir) {
        Remove-Item -Recurse -Force $stagingDir
    }
}

$finalShim = Join-Path $resolvedInstall "shim\submate-agy.cmd"
Write-Host "Installed submate-agy-plugin (SHA-256 verified: $actualHash)"
Write-Host "Location : $resolvedInstall"
Write-Host "Command  : `"$finalShim`" help"
