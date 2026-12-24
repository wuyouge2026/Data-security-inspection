# =============================================================================
# build_release.ps1 - P6 packaging script (plan 4.8)
# Flow: frontend build -> exe build -> release layout (exe+rules+manual)
#       -> in-place -selftest (delivery DoD) -> SHA256SUMS + manifest -> ZIP
#       -> (optional) Inno Setup installer
# Usage: powershell -File scripts\build_release.ps1 [-Version 2.0.0] [-SkipInstaller]
# NOTE: keep this script ASCII-only (Windows PowerShell ANSI parsing safety).
# =============================================================================
param([string]$Version = "2.0.0", [switch]$SkipInstaller)

$ErrorActionPreference = "Stop"
$goRoot = Split-Path -Parent $PSScriptRoot           # dsra-go/
$dsraRoot = Split-Path -Parent $goRoot               # dsra_software/ (python rule packs)
Set-Location $goRoot

Write-Host "== [1/7] frontend build ==" -ForegroundColor Cyan
Push-Location frontend
npm install --no-audit --no-fund | Out-Null
npm run build
if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
Pop-Location

Write-Host "== [2/7] go production build ==" -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
go build -tags desktop,production -o build/bin/DSRA-Go.exe .
if ($LASTEXITCODE -ne 0) { throw "exe build failed" }

Write-Host "== [3/7] release layout ==" -ForegroundColor Cyan
$rel = Join-Path $goRoot "release/DSRA-Go-v$Version"
if (Test-Path $rel) { Remove-Item $rel -Recurse -Force }
New-Item (Join-Path $rel "rules") -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $goRoot "build/bin/DSRA-Go.exe") $rel/
Copy-Item (Join-Path $dsraRoot "rules\*.json") (Join-Path $rel "rules")
# rules pack manifest (sha256 per rule file; verification via VerifyRulesPack)
$ruleManifest = @()
Get-ChildItem (Join-Path $rel "rules") -Filter "*.json" | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    $ruleManifest += [ordered]@{ name = $_.Name; sha256 = $h; bytes = $_.Length }
}
[ordered]@{ pack = "layerA-rules"; generated_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); files = $ruleManifest } |
    ConvertTo-Json -Depth 3 | Out-File (Join-Path $rel "rules\manifest.json") -Encoding utf8
Copy-Item (Join-Path $goRoot "docs/使用手册_Go版.md") (Join-Path $rel "使用手册.md")
Copy-Item (Join-Path $goRoot "docs/README_release.txt") (Join-Path $rel "README.txt")

Write-Host "== [4/7] delivery DoD: in-place selftest ==" -ForegroundColor Cyan
Push-Location $rel
$selftestOut = & .\DSRA-Go.exe -selftest 2>&1
$selftestExit = $LASTEXITCODE
$selftestOut | Select-Object -Last 3
Pop-Location
if ($selftestExit -ne 0) { throw "release -selftest FAILED (delivery DoD)" }
if (($selftestOut -join "`n") -notmatch "config_baseline 8") {
    Write-Warning "selftest tech-check did not use full rule path; verify rules deployment"
}

Write-Host "== [5/7] SHA256SUMS + manifest ==" -ForegroundColor Cyan
$hashLines = Get-ChildItem $rel -Recurse -File | Sort-Object FullName | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    "{0}  {1}" -f $h, $_.FullName.Substring($rel.Length + 1)
}
$hashLines | Out-File (Join-Path $rel "SHA256SUMS.txt") -Encoding ascii

$manifest = [ordered]@{
    product  = "DSRA-Go"
    version  = $Version
    built_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    go       = (go version)
    selftest = "PASS"
    files    = (Get-ChildItem $rel -Recurse -File | ForEach-Object {
        [ordered]@{ path = $_.FullName.Substring($rel.Length + 1); bytes = $_.Length }
    })
}
$manifest | ConvertTo-Json -Depth 4 | Out-File (Join-Path $rel "manifest.json") -Encoding utf8

Write-Host "== [6/7] portable ZIP ==" -ForegroundColor Cyan
$zip = Join-Path $goRoot "release/DSRA-Go-v$Version-win64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $rel -DestinationPath $zip
Write-Host ("ZIP: {0} ({1:N1} MB)" -f $zip, ((Get-Item $zip).Length / 1MB))

Write-Host "== [7/7] Inno Setup installer (optional) ==" -ForegroundColor Cyan
$iscc = @("C:\Program Files (x86)\Inno Setup 6\ISCC.exe", "C:\Program Files\Inno Setup 6\ISCC.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if ($SkipInstaller) {
    Write-Host "skipped by parameter"
} elseif ($iscc) {
    & $iscc (Join-Path $goRoot "installer.iss")
    Write-Host ("installer output: release\DSRA-Go-v{0}-setup.exe" -f $Version)
} else {
    Write-Warning "Inno Setup 6 not found; installer.iss is ready, compile it on a host with ISCC.exe"
}

Write-Host ""
Write-Host "== RELEASE DONE ==" -ForegroundColor Green
Write-Host ("portable zip : {0}" -f $zip)
Write-Host ("layout       : {0}" -f $rel)
