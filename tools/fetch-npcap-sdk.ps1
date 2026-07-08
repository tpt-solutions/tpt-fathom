<#
.SYNOPSIS
    Downloads and extracts the Npcap SDK (headers + import libs) into vendor/npcap-sdk/,
    needed to link fathom-capture's `pcap` crate dependency on Windows.

.DESCRIPTION
    This is a build-time-only dependency: it provides wpcap.lib/Packet.lib for the linker,
    not the actual capture driver. To run live capture, install the Npcap runtime separately
    from https://npcap.com/#download.
#>
param(
    [string]$Version = "1.15"
)

$ErrorActionPreference = "Stop"

$repoRoot = Resolve-Path "$PSScriptRoot/.."
$vendorDir = Join-Path $repoRoot "vendor"
$sdkDir = Join-Path $vendorDir "npcap-sdk"

if (Test-Path (Join-Path $sdkDir "Lib/x64/wpcap.lib")) {
    Write-Host "Npcap SDK already present at $sdkDir"
    exit 0
}

New-Item -ItemType Directory -Force -Path $vendorDir | Out-Null
$zipPath = Join-Path $vendorDir "npcap-sdk-$Version.zip"
$url = "https://npcap.com/dist/npcap-sdk-$Version.zip"

Write-Host "Downloading $url ..."
Invoke-WebRequest -Uri $url -OutFile $zipPath

Write-Host "Extracting Include/ and Lib/ into $sdkDir ..."
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $sdkDir
Expand-Archive -Path $zipPath -DestinationPath $sdkDir -Force
Get-ChildItem $sdkDir -Exclude "Include", "Lib" | Remove-Item -Recurse -Force
Remove-Item $zipPath

Write-Host "Npcap SDK $Version installed to $sdkDir"
