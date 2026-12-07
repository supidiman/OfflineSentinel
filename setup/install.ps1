# OfflineSentinel: one-command install on Windows (step 1 of 3).
#
#   powershell -ExecutionPolicy Bypass -File .\setup\install.ps1          # GPU if available
#   powershell -ExecutionPolicy Bypass -File .\setup\install.ps1 -Cpu     # force CPU only
#
# Checks Ollama and Docker, downloads the two models (~5.8 GB, the only step that needs internet),
# pins the embedding model to the CPU (see below), builds the "offlinesentinel" model and starts
# Open WebUI on http://localhost:3000.
# Then: (2) create your account in the browser, (3) run setup\configure_webui.ps1
param([switch]$Cpu, [switch]$Recreate, [switch]$EmbedOnGpu)
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot

function Step($m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "  [OK]   $m" -ForegroundColor Green }
function Fail($m) { Write-Host "  [HATA] $m" -ForegroundColor Red; exit 1 }

Step "1/5 Ollama"
if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    Fail "Ollama bulunamadi. https://ollama.com/download adresinden kurun, PowerShell'i kapatip acin, tekrar calistirin."
}
$up = $false
for ($i = 0; $i -lt 2 -and -not $up; $i++) {
    try { Invoke-RestMethod "http://localhost:11434/api/version" -TimeoutSec 5 | Out-Null; $up = $true }
    catch {
        if ($i -eq 0) {
            Write-Host "  Ollama calismiyor, baslatiliyor..."
            $app = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe"
            if (Test-Path $app) { Start-Process $app } else { Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden }
            Start-Sleep -Seconds 8
        }
    }
}
if (-not $up) { Fail "Ollama yanit vermiyor. Baslat menusunden Ollama uygulamasini acin ve tekrar deneyin." }
Ok "Ollama calisiyor"

Step "2/5 Docker"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "Docker Desktop bulunamadi (INSTALL.md 1. adim)." }
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Fail ("Docker Desktop calismiyor. Acin ve 'Engine running' yazisini bekleyin. " +
          "'WSL not installed' hatasi varsa yonetici PowerShell'de: wsl --install --no-distribution, sonra yeniden baslatin.")
}
Ok "Docker calisiyor"

Step "3/5 Modeller (ilk seferde ~5.8 GB indirilir)"
foreach ($m in @("qwen3:8b", "qwen3-embedding:0.6b")) {
    ollama show $m *> $null
    if ($LASTEXITCODE -eq 0) { Ok "$m zaten var (indirilmedi)"; continue }
    $done = $false
    for ($try = 1; $try -le 3 -and -not $done; $try++) {
        ollama pull $m
        if ($LASTEXITCODE -eq 0) { $done = $true }
        else { Write-Host "  Indirme kesildi, tekrar deneniyor ($try/3)..." -ForegroundColor Yellow; Start-Sleep -Seconds 5 }
    }
    if (-not $done) { Fail "$m indirilemedi. Internet baglantisini kontrol edip tekrar calistirin (kaldigi yerden devam eder)." }
    Ok $m
}

# The embedding model (0.6B) runs on the CPU: fast enough (about 0.1 s per chunk), leaves the whole GPU memory
# to qwen3:8b, and avoids embedding crashes seen with some GPU / driver combinations. Same model name, so
# Open WebUI and the other scripts need no change. -EmbedOnGpu skips this step.
if (-not $EmbedOnGpu) {
    $mf = Join-Path $env:TEMP "offlinesentinel-embed.Modelfile"
    [IO.File]::WriteAllText($mf, "FROM qwen3-embedding:0.6b`nPARAMETER num_gpu 0`n", (New-Object Text.UTF8Encoding $false))
    ollama create qwen3-embedding:0.6b -f $mf | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "qwen3-embedding:0.6b islemcide calisacak sekilde ayarlandi (num_gpu 0)" }
    else { Write-Host "  [!]    Embedding modeli islemciye sabitlenemedi; ekran kartinda calisacak." -ForegroundColor Yellow }
    Remove-Item $mf -ErrorAction SilentlyContinue
}

Step "4/5 offlinesentinel modeli"
$bargs = @{}
if ($Cpu) { $bargs.Cpu = $true }
& (Join-Path $Root "model\build_model.ps1") @bargs
if ($LASTEXITCODE -ne 0) { Fail "Model olusturulamadi." }
Ok "offlinesentinel olusturuldu"

Step "5/5 Open WebUI"
$wargs = @{}
if ($Recreate) { $wargs.Recreate = $true }
& (Join-Path $PSScriptRoot "start_webui.ps1") @wargs
if ($LASTEXITCODE -ne 0) { Fail "Open WebUI baslatilamadi (docker logs open-webui)." }

Write-Host @"

Kurulum tamam. Simdi:
  2) Tarayicida http://localhost:3000 -> hesap olusturun (ilk hesap yonetici olur)
  3) powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1
     (bilgi tabanini olusturur, 40 dokumani yukler, filtreyi ve modeli ayarlar)
"@ -ForegroundColor Green
