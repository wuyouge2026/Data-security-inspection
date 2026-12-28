# =============================================================================
# build_release.ps1 - P6 packaging script (plan 4.8)
# Flow: frontend build -> exe build -> release layout (exe+rules+manual)
#       -> in-place -selftest (delivery DoD) -> SHA256SUMS + manifest -> ZIP
#       -> (optional) Inno Setup installer
# Usage: powershell -File scripts\build_release.ps1 [-Version 2.0.0] [-SkipInstaller]
# NOTE: this file MUST stay UTF-8 with BOM (Chinese doc paths; powershell.exe 5.1 ANSI parsing safety).
# =============================================================================
param([string]$Version = "2.0.0", [switch]$SkipInstaller)

$ErrorActionPreference = "Stop"
$goRoot = Split-Path -Parent $PSScriptRoot           # dsra-go/
$dsraRoot = Split-Path -Parent $goRoot               # dsra_software/ (python rule packs)
Set-Location $goRoot

Write-Host "== [1/7] frontend build ==" -ForegroundColor Cyan
Push-Location frontend
npm install --no-audit --no-fund | Out-Null
if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
npm run build
if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
Pop-Location

Write-Host "== [2/7] go production build ==" -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
# 版本注入：main.Version 与交付物/安装包口径一致（修复四处版本口径漂移）
go build -tags desktop,production -ldflags "-X main.Version=$Version" -o build/bin/DSRA-Go.exe .
if ($LASTEXITCODE -ne 0) { throw "exe build failed" }

Write-Host "== [3/7] release layout ==" -ForegroundColor Cyan
$rel = Join-Path $goRoot "release/DSRA-Go-v$Version"
if (Test-Path $rel) {
    # P0 guard: never silently destroy user assessment data left by in-place runs.
    $dataDir = Join-Path $rel "data"
    if (Test-Path $dataDir) {
        $bk = Join-Path $goRoot ("release/data_backup_" + (Get-Date -Format "yyyyMMdd_HHmmss"))
        Move-Item $dataDir $bk
        Write-Warning ("existing user data preserved at: " + $bk)
    }
    Remove-Item $rel -Recurse -Force
}
New-Item (Join-Path $rel "rules") -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $goRoot "build/bin/DSRA-Go.exe") $rel/
Copy-Item (Join-Path $dsraRoot "rules\*.json") (Join-Path $rel "rules")
# 分类分级模板库 / Banner 指纹库 / 弱口令字典（子目录整拷：AC-005 模板加载与 LayerB 指纹依赖）
Copy-Item (Join-Path $dsraRoot "rules\classification_templates") (Join-Path $rel "rules") -Recurse -Force
Copy-Item (Join-Path $dsraRoot "rules\fingerprints") (Join-Path $rel "rules") -Recurse -Force
Copy-Item (Join-Path $dsraRoot "rules\weak_passwords.txt") (Join-Path $rel "rules") -ErrorAction SilentlyContinue
# trust anchor for rulepack verify in release (P2 fix)
Copy-Item (Join-Path $dsraRoot "rules\rulepack_public.pem") (Join-Path $rel "rules") -ErrorAction SilentlyContinue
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
# UTF-8 (no BOM) + forward slashes so sha256sum -c works everywhere;
# exclude data/ (must not exist here, defense in depth against credential leak)
$hashFiles = Get-ChildItem $rel -Recurse -File | Where-Object {
    -not $_.FullName.StartsWith((Join-Path $rel "data"), [System.StringComparison]::OrdinalIgnoreCase)
} | Sort-Object FullName
$hashLines = $hashFiles | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    "{0}  {1}" -f $h, ($_.FullName.Substring($rel.Length + 1) -replace '\\','/')
}
[System.IO.File]::WriteAllLines((Join-Path $rel "SHA256SUMS.txt"), $hashLines, (New-Object System.Text.UTF8Encoding($false)))
# self-verify the checklist before shipping
$bad = 0
# NOTE: PS 5.1 Get-Content defaults to ANSI; the checklist is UTF-8 (no BOM).
Get-Content (Join-Path $rel "SHA256SUMS.txt") -Encoding UTF8 | ForEach-Object {
    if ($_.Trim() -ne "") {
        $parts = $_ -split '  ', 2
        $p = Join-Path $rel ($parts[1] -replace '/','\\')
        if (-not (Test-Path $p)) { $bad++ }
        elseif ((Get-FileHash $p -Algorithm SHA256).Hash -ne $parts[0]) { $bad++ }
    }
}
if ($bad -gt 0) { throw ("SHA256SUMS self-verify FAILED: " + $bad + " mismatch(es)") }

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
# Build ZIP manually with forward-slash entry names (APPNOTE compliant); Compress-Archive
# emits backslash entries that break non-Windows extractors. Exclude data/ always.
Add-Type -AssemblyName System.IO.Compression
$fs = [System.IO.File]::Open($zip, [System.IO.FileMode]::Create)
$arc = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    Get-ChildItem $rel -Recurse -File | Where-Object {
        -not $_.FullName.StartsWith((Join-Path $rel "data"), [System.StringComparison]::OrdinalIgnoreCase)
    } | Sort-Object FullName | ForEach-Object {
        $entryName = "DSRA-Go-v$Version/" + ($_.FullName.Substring($rel.Length + 1) -replace '\\','/')
        $entry = $arc.CreateEntry($entryName, [System.IO.Compression.CompressionLevel]::Optimal)
        $es = $entry.Open()
        $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
        $es.Write($bytes, 0, $bytes.Length)
        $es.Dispose()
    }
} finally { $arc.Dispose(); $fs.Dispose() }
Write-Host ("ZIP: {0} ({1:N1} MB)" -f $zip, ((Get-Item $zip).Length / 1MB))

Write-Host "== [7/7] Inno Setup installer (optional) ==" -ForegroundColor Cyan
$iscc = @(
	"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
	"C:\Program Files\Inno Setup 6\ISCC.exe",
	(Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe") # 用户目录安装（winget 默认）
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($SkipInstaller) {
    Write-Host "skipped by parameter"
} elseif ($iscc) {
    # 版本口径联动：iss 由 /D 注入同一版本（iss 内 #ifndef 回退默认 2.0.0）
    & $iscc "/DMyAppVersion=$Version" (Join-Path $goRoot "installer.iss")
    if ($LASTEXITCODE -ne 0) { throw "ISCC compile failed" }
    Write-Host ("installer output: release\DSRA-Go-v{0}-setup.exe" -f $Version)
} else {
    Write-Warning "Inno Setup 6 not found; installer.iss is ready, compile it on a host with ISCC.exe"
}

Write-Host ""
Write-Host "== RELEASE DONE ==" -ForegroundColor Green
Write-Host ("portable zip : {0}" -f $zip)
Write-Host ("layout       : {0}" -f $rel)
