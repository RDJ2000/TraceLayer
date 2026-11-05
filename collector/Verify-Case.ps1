<#
.SYNOPSIS  Re-hash a TraceLayer case folder and compare against manifest.sha256.
.NOTE      Detects accidental change or casual tampering. A local admin attacker could rewrite both
           files and the manifest, so copy the manifest hash somewhere off-machine for stronger proof.
#>
param([Parameter(Mandatory)][string]$Case)
$manifest = Join-Path $Case 'manifest.sha256'
if (-not (Test-Path $manifest)) { Write-Error "No manifest.sha256 in $Case"; exit 2 }
$bad = 0; $n = 0
foreach ($line in Get-Content $manifest) {
  if ($line -notmatch '^([0-9A-Fa-f]{64}) \*(.+)$') { continue }
  $expected = $Matches[1]; $rel = $Matches[2]; $n++
  $p = Join-Path $Case $rel
  if (-not (Test-Path -LiteralPath $p)) { Write-Host "MISSING  $rel"; $bad++; continue }
  $actual = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
  if ($actual -ne $expected) { Write-Host "MODIFIED $rel"; $bad++ }
}
$extra = Get-ChildItem $Case -Recurse -File | Where-Object { $_.Name -ne 'manifest.sha256' } | ForEach-Object { $_.FullName.Substring($Case.TrimEnd('\').Length + 1) } |
  Where-Object { -not (Select-String -Path $manifest -SimpleMatch "*$_" -Quiet) }
foreach ($e in $extra) { Write-Host "UNLISTED $e"; $bad++ }
$mh = (Get-FileHash $manifest -Algorithm SHA256).Hash
Write-Host "Checked $n files. Problems: $bad. Manifest SHA-256: $mh"
exit ([int]($bad -gt 0))
