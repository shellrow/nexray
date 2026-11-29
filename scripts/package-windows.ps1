# Unsigned native packaging for Windows.
<#
.SYNOPSIS
Build unsigned Nexray installers or inspect packaging prerequisites.
.EXAMPLE
./scripts/package-windows.ps1 -Check
.EXAMPLE
./scripts/package-windows.ps1 -Formats nsis,msi,msix
#>
[CmdletBinding()]
param(
    [switch]$Inspect,
    [switch]$Check,
    [ValidateSet('build', 'inspect', 'doctor')]
    [string]$Action = 'build',
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string]$Target,
    [string[]]$Formats,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (($Inspect -and $Check) -or (($Inspect -or $Check) -and $PSBoundParameters.ContainsKey('Action'))) {
    throw 'Choose only one mode: -Inspect, -Check, or -Action.'
}
if ($Inspect) { $Action = 'inspect' }
if ($Check) { $Action = 'doctor' }

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Windows packaging requires Windows with an MSVC developer environment.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$selectors = @('--config', (Join-Path $repoRoot 'crates/nexray-app/Guic.toml'))
if ($Target) { $selectors += @('--target', $Target) }
if ($Formats) {
    # Accept both PowerShell arrays and a quoted comma-separated argument.
    $normalizedFormats = @(
        foreach ($entry in $Formats) {
            foreach ($format in $entry.Split(',')) {
                $value = $format.Trim().ToLowerInvariant()
                if ($value -notin @('nsis', 'msi', 'msix')) {
                    throw "Unsupported Windows package format: '$format'. Use nsis, msi, or msix."
                }
                $value
            }
        }
    )
    $selectors += @('--formats', (($normalizedFormats | Select-Object -Unique) -join ','))
}

function Invoke-Guic([string]$Command) {
    $cargoArgs = @('guic', $Command) + $selectors
    if ($DryRun) {
        $quoted = $cargoArgs | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }
        Write-Output ('cargo ' + ($quoted -join ' '))
        return
    }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo guic $Command failed with exit code $LASTEXITCODE"
    }
}

Push-Location -LiteralPath $repoRoot
try {
    if ($Action -eq 'build') { Invoke-Guic 'doctor' }
    Invoke-Guic $Action
} finally {
    Pop-Location
}
