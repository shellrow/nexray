# Run manually after installing Nexray. Registers an optional Open With handler
# for the current user; it does not replace Windows default application choices.
param([Parameter(Mandatory=$true)][string]$Executable, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$classes = 'HKCU:\Software\Classes'
$applicationKey = "$classes\Applications\nexray.exe"
if ($Remove) {
    if (Test-Path $applicationKey) { Remove-Item $applicationKey -Recurse }
    foreach ($extension in @('.pcap', '.pcapng', '.cap')) {
        $key = "$classes\$extension\OpenWithList\nexray.exe"
        if (Test-Path $key) { Remove-Item $key -Recurse }
    }
    exit
}
$resolved = (Resolve-Path -LiteralPath $Executable).Path
if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw 'Executable is not a file' }
if ($resolved.Contains('"')) { throw 'Executable path contains an invalid quote' }
$command = '"' + $resolved + '" "%1"'
New-Item "$applicationKey\shell\open\command" -Force | Out-Null
Set-Item "$applicationKey\shell\open\command" -Value $command
foreach ($extension in @('.pcap', '.pcapng', '.cap')) {
    New-Item "$classes\$extension\OpenWithList\nexray.exe" -Force | Out-Null
}
