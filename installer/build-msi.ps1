# Builds TraceLayer-<version>-x64.msi with the WiX Toolset 3.x binaries.
# Usage: .\installer\build-msi.ps1 -Wix <folder with candle.exe, light.exe, WixUIExtension.dll> [-Out <folder>]
# Run after: (ui\app) npx ng build ; (core) cargo build --release
param(
  [Parameter(Mandatory = $true)][string]$Wix,
  [string]$Out = "$PSScriptRoot\out"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$rel  = Join-Path $root 'core\target\release'
$ver  = '1.0.0'

foreach ($f in 'candle.exe', 'light.exe', 'WixUIExtension.dll') { if (-not (Test-Path (Join-Path $Wix $f))) { throw "$f not found in $Wix" } }
foreach ($f in 'tl-app.exe', 'tl.exe', 'WebView2Loader.dll') { if (-not (Test-Path (Join-Path $rel $f))) { throw "$f not found in $rel (build first)" } }

# Stage exactly what ships.
$src = Join-Path $Out 'stage'
Remove-Item $src -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$src\collector", "$Out\obj" | Out-Null
Copy-Item "$rel\tl-app.exe"        "$src\TraceLayer.exe"
Copy-Item "$rel\tl.exe"            "$src\tl.exe"
Copy-Item "$rel\WebView2Loader.dll" "$src\WebView2Loader.dll"
Copy-Item "$root\core\tl-app\icons\icon.ico" "$src\icon.ico"
Copy-Item "$root\collector\Collect-TraceLayer.ps1", "$root\collector\Verify-Case.ps1", "$root\collector\run-collector.cmd" "$src\collector"

$msi = Join-Path $Out "TraceLayer-$ver-x64.msi"
& "$Wix\candle.exe" -nologo -arch x64 -dSrc="$src" -ext "$Wix\WixUIExtension.dll" -out "$Out\obj\" "$PSScriptRoot\TraceLayer.wxs"
if ($LASTEXITCODE) { throw 'candle failed' }
& "$Wix\light.exe" -nologo -ext "$Wix\WixUIExtension.dll" -cultures:en-us -out $msi "$Out\obj\TraceLayer.wixobj"
if ($LASTEXITCODE) { throw 'light failed' }

$h = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()
Set-Content -Path "$msi.sha256" -Value "$h  $(Split-Path $msi -Leaf)" -Encoding ascii
"{0}  ({1:N1} MB)`nSHA-256 {2}" -f $msi, ((Get-Item $msi).Length / 1MB), $h
