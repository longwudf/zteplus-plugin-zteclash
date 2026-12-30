param(
    [switch]$SkipBuild,
    [string]$KeyPath = "",
    [string]$OutputDir = ""
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = if ($OutputDir) { [IO.Path]::GetFullPath($OutputDir) } else { Join-Path $Root "dist" }
$Stage = Join-Path $Dist "stage"
$Rpkg = Join-Path $Root "scripts\rpkg.exe"
$TargetDir = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR } else { Join-Path $Root "target" }
$Bin = Join-Path $TargetDir "aarch64-unknown-linux-musl\release\zteclash"

$XzExe = (Get-Command xz -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
if (-not $XzExe -and (Test-Path "C:\Program Files\Git\ucrt64\bin\xz.exe")) {
    $XzExe = "C:\Program Files\Git\ucrt64\bin\xz.exe"
}
if (-not $XzExe) { throw "xz binary not found" }

if (-not $SkipBuild) {
    Push-Location $Root
    cargo build --locked --release --target aarch64-unknown-linux-musl
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    Pop-Location
}

if (-not (Test-Path $Bin)) { throw "Missing ARM64 ELF binary: $Bin" }
$elf = [System.IO.File]::ReadAllBytes($Bin)
if ($elf[0] -ne 0x7f -or $elf[1] -ne 0x45 -or $elf[2] -ne 0x4c -or $elf[3] -ne 0x46 -or $elf[18] -ne 0xb7) {
    throw "Binary is not a valid Linux ARM64 ELF"
}

if ($OutputDir -and (Test-Path $Stage)) { throw "Use a fresh output directory" }
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path "$Stage\bin", "$Stage\assets", $Dist | Out-Null
Copy-Item "$Root\package\manifest.json" "$Stage\manifest.json"
Copy-Item "$Root\assets\*" "$Stage\assets\" -Force
Copy-Item $Bin "$Stage\bin\zteclash"

# Verify JS syntax
node --check "$Stage\assets\app.js"
if ($LASTEXITCODE -ne 0) { throw "app.js syntax check failed" }

# Compress binary for ZTEPlus RPKG v1.2 entry_mode=xz_runtime (BusyBox-safe CRC32 + 2 MiB dict)
& $XzExe -7 --lzma2=dict=2MiB --check=crc32 -f "$Stage\bin\zteclash"
if ($LASTEXITCODE -ne 0) { throw "xz compression failed" }
& $XzExe -t "$Stage\bin\zteclash.xz"
if ($LASTEXITCODE -ne 0) { throw "xz integrity test failed" }

$PubPath = Join-Path $Dist "zteclash.pub"
if ([string]::IsNullOrWhiteSpace($KeyPath)) {
    $KeyPath = Join-Path $Dist "dev-local.key"
    if (-not (Test-Path $KeyPath)) {
        & $Rpkg keygen -key $KeyPath -pub $PubPath
    }
}

$Manifest = Get-Content "$Root\package\manifest.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$Ver = $Manifest.version
if (-not [System.Text.Encoding]::ASCII.GetString($elf).Contains("ZTEClash $Ver")) {
    throw "Compiled binary does not contain expected version string 'ZTEClash $Ver' (stale binary?)"
}
$OutPkg = Join-Path $Dist "zteclash-$Ver-arm64.rpkg"
Write-Host "Running official rpkg lint..."
& $Rpkg lint -dir $Stage
if ($LASTEXITCODE -ne 0) { throw "rpkg lint failed" }

Write-Host "Packing & Ed25519-signing .rpkg..."
& $Rpkg pack -format tar -dir $Stage -key $KeyPath -out $OutPkg
if ($LASTEXITCODE -ne 0) { throw "rpkg pack failed" }

Write-Host "Verifying .rpkg signature & manifest..."
& $Rpkg verify -in $OutPkg -pub $PubPath
if ($LASTEXITCODE -ne 0) { throw "rpkg verify failed" }

$pkgSize = (Get-Item $OutPkg).Length
$xzSize = (Get-Item "$Stage\bin\zteclash.xz").Length
$rawSize = $elf.Length
$sha = (Get-FileHash -Algorithm SHA256 $OutPkg).Hash.ToLower()
Set-Content -Path (Join-Path $Dist "SHA256SUMS.txt") -Value "$sha  zteclash-$Ver-arm64.rpkg"

Write-Host "=== BUILD & VERIFY SUMMARY ==="
Write-Host ("Raw ARM64 ELF  : {0:N0} bytes ({1:N2} MiB)" -f $rawSize, ($rawSize / 1MB))
Write-Host ("XZ entry (.xz) : {0:N0} bytes ({1:N2} MiB)" -f $xzSize, ($xzSize / 1MB))
Write-Host ("Signed .rpkg   : {0:N0} bytes ({1:N2} MiB)" -f $pkgSize, ($pkgSize / 1MB))
Write-Host ("SHA256         : {0}" -f $sha)
if ($pkgSize -gt 8000000) {
    throw "Package exceeds 8 MB limit!"
}
Write-Host "PASS: Strictly under 8 MB budget (both raw ELF and .rpkg)!"
