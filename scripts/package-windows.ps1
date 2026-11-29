# Unsigned native packaging for Windows.
<#
.SYNOPSIS
Build an x64 Microsoft Store MSIX or a custom unsigned installer.
.EXAMPLE
./scripts/package-windows.ps1 -Store -Check
.EXAMPLE
./scripts/package-windows.ps1 -Formats nsis,msi,msix
#>
[CmdletBinding()]
param(
    [switch]$Store,
    [string]$IdentityName = $env:NEXRAY_STORE_IDENTITY_NAME,
    [string]$Publisher = $env:NEXRAY_STORE_PUBLISHER,
    [string]$PublisherDisplayName = $env:NEXRAY_STORE_PUBLISHER_DISPLAY_NAME,
    [string]$StoreVersion,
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

if ($Store) {
    if (($Target -and $Target -ne 'x86_64-pc-windows-msvc') -or ($Formats -and ($Formats -join ',') -ne 'msix')) {
        throw '-Store builds an x64 MSIX.'
    }
    $Target = 'x86_64-pc-windows-msvc'
    $Formats = @('msix')
    if (-not $IdentityName -and -not $PSBoundParameters.ContainsKey('IdentityName')) {
        $IdentityName = 'Foctal.Nexray'
    }
    if ($IdentityName -cnotmatch '^[A-Za-z0-9.-]{3,50}$') {
        throw 'Set IdentityName to the Nexray Package/Identity/Name from Partner Center (see docs/packaging.md).'
    }
    if ($PSBoundParameters.ContainsKey('StoreVersion')) {
        if ($StoreVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+\.0$' -or
            -not ($parsedVersion = $StoreVersion -as [version]) -or
            ($parsedVersion.Major, $parsedVersion.Minor, $parsedVersion.Build | Where-Object { $_ -gt 65535 })) {
            throw 'StoreVersion requires four numbers from 0 to 65535 and a final zero.'
        }
    }
} elseif ($PSBoundParameters.ContainsKey('StoreVersion') -or $PSBoundParameters.ContainsKey('IdentityName') -or
          $PSBoundParameters.ContainsKey('Publisher') -or $PSBoundParameters.ContainsKey('PublisherDisplayName')) {
    throw 'Use -Store when specifying Partner Center settings.'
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
    $cargoArgs = @('guic', $Command, '--json') + $selectors
    if ($DryRun) {
        $quoted = $cargoArgs | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }
        Write-Output ('cargo ' + ($quoted -join ' '))
        return
    }
    $report = & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo guic $Command failed with exit code ${LASTEXITCODE}: $($report -join [Environment]::NewLine)"
    }
    $report
}

function New-StorePackage($Report, [string]$MakeAppx) {
    $packages = @($Report.outputs | Where-Object format -eq 'msix')
    if (-not $Report.complete -or $packages.Count -ne 1 -or $Report.target -ne $Target) {
        throw 'Expected one complete x64 MSIX build report.'
    }
    # Use the GUIC payload for its assets, executable, license and file associations.
    # Store identity names can be valid MSIX names without being GUIC reverse-domain IDs.
    $source = $packages[0].path
    $output = [IO.Path]::GetDirectoryName($source)
    $work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    $payload = Join-Path $work 'payload'
    [void][IO.Directory]::CreateDirectory($work)
    $package = $null
    try {
        & $MakeAppx unpack /p $source /d $payload /no
        if ($LASTEXITCODE -ne 0) { throw 'MakeAppx unpack failed.' }
        $manifestPath = Join-Path $payload 'AppxManifest.xml'
        $manifest = New-Object System.Xml.XmlDocument
        $manifest.Load($manifestPath)
        $app = $manifest.Package.Applications.Application
        if ($manifest.Package.Properties.DisplayName -cne 'Nexray' -or $app.VisualElements.DisplayName -cne 'Nexray') {
            throw 'The package and application display names must match the Store reservation for Nexray.'
        }
        $identity = $manifest.Package.Identity
        $identity.SetAttribute('Name', $IdentityName)
        if ($Publisher) { $identity.SetAttribute('Publisher', $Publisher) }
        if ($StoreVersion) { $identity.SetAttribute('Version', $StoreVersion) }
        if ($PublisherDisplayName) { $manifest.Package.Properties.PublisherDisplayName = $PublisherDisplayName }
        # Explorer should launch one instance per capture file selected by the user.
        $uap = 'http://schemas.microsoft.com/appx/manifest/uap/windows10'
        foreach ($association in @($manifest.GetElementsByTagName('FileTypeAssociation', $uap))) {
            $document = $manifest.CreateElement('uap3', 'FileTypeAssociation', "$uap/3")
            foreach ($attribute in $association.Attributes) {
                [void]$document.Attributes.Append($attribute.CloneNode($true))
            }
            $document.SetAttribute('MultiSelectModel', 'Document')
            while ($association.FirstChild) { [void]$document.AppendChild($association.FirstChild) }
            [void]$association.ParentNode.ReplaceChild($document, $association)
        }

        # The native MSVC build uses the retail desktop runtime supplied by the Store.
        $runtime = $manifest.CreateElement('PackageDependency', $manifest.DocumentElement.NamespaceURI)
        $runtime.SetAttribute('Name', 'Microsoft.VCLibs.140.00.UWPDesktop')
        $runtime.SetAttribute('Publisher', 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US')
        $runtime.SetAttribute('MinVersion', '14.0.24217.0')
        [void]$manifest.Package.Dependencies.AppendChild($runtime)
        $manifest.Save($manifestPath)

        # MakeAppx regenerates these footprint files from the final manifest and payload.
        foreach ($name in '[Content_Types].xml', 'AppxBlockMap.xml', 'AppxSignature.p7x') {
            $footprint = Join-Path $payload $name
            if (Test-Path -LiteralPath $footprint) { Remove-Item -LiteralPath $footprint }
        }
        $filename = 'Nexray-{0}-x64-store.msix' -f $identity.GetAttribute('Version')
        $package = [IO.Path]::Combine($output, ('{0}.partial.msix' -f [guid]::NewGuid()))
        & $MakeAppx pack /d $payload /p $package /no
        if ($LASTEXITCODE -ne 0) { throw 'MakeAppx Store package validation or packing failed.' }
        $destination = [IO.Path]::Combine($output, $filename)
        [IO.File]::Move($package, $destination)
        Write-Output "Store submission package: $destination"
    } finally {
        if ($package) { [IO.File]::Delete($package) }
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

$consoleEncoding = [Console]::OutputEncoding
Push-Location -LiteralPath $repoRoot
try {
    # Cargo writes UTF-8 JSON, including paths on localized Windows installations.
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    if ($Store -and $Action -eq 'build' -and -not $DryRun) {
        $doctor = Invoke-Guic 'doctor' | Out-String | ConvertFrom-Json
        $build = Invoke-Guic 'build' | Out-String | ConvertFrom-Json
        New-StorePackage $build $doctor.tool_paths.'makeappx.exe'
    } else {
        if ($Action -eq 'build') { Invoke-Guic 'doctor' }
        Invoke-Guic $Action
        if ($Store) {
            Write-Host "Store identity name: $IdentityName"
            if ($Publisher) { Write-Host "Store publisher override: $Publisher" }
            if ($PublisherDisplayName) { Write-Host "Store publisher display name override: $PublisherDisplayName" }
            if ($StoreVersion) { Write-Host "Store version: $StoreVersion" }
            if ($DryRun -and $Action -eq 'build') {
                Write-Host 'Unpack this build, apply the Partner Center identity, then validate and pack with MakeAppx.'
            }
        }
    }
} finally {
    [Console]::OutputEncoding = $consoleEncoding
    Pop-Location
}
