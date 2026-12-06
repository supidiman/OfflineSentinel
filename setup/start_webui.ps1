# OfflineSentinel: starts Open WebUI offline, connected to Ollama.
# Prerequisite: Ollama is running on the host with the qwen3:8b, qwen3-embedding:0.6b and offlinesentinel models.
# Usage:  .\start_webui.ps1        → http://localhost:3000
#   .\start_webui.ps1 -Recreate  → recreates the container to apply new settings
#                                  (users, knowledge base and models stay in the volume)
param([int]$Port = 3000, [string]$Image = "ghcr.io/open-webui/open-webui:main", [switch]$Recreate)

$name = "open-webui"

# Fail fast with a clear message instead of a long docker error
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "Docker not found. Install Docker Desktop (see INSTALL.md) and open it." -ForegroundColor Red; exit 1
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker Desktop is not running. Open it, wait for 'Engine running', then run this again." -ForegroundColor Red
    Write-Host "If it says 'WSL not installed': run  wsl --install --no-distribution  as administrator and restart." -ForegroundColor Yellow
    exit 1
}
try { Invoke-RestMethod "http://localhost:11434/api/version" -TimeoutSec 5 | Out-Null }
catch { Write-Host "Warning: Ollama is not answering on port 11434. Open the Ollama app (after a restart it may not start by itself)." -ForegroundColor Yellow }
$var = [bool](docker ps -a --format "{{.Names}}" | Select-String -Quiet "^$name$")
if ($var -and $Recreate) {
    Write-Host "Recreating the '$name' container (data is kept)..."
    docker rm -f $name | Out-Null
    $var = $false
}
if ($var) {
    Write-Host "The '$name' container already exists, starting it..."
    docker start $name | Out-Null
} else {
    # ENABLE_PERSISTENT_CONFIG=false: settings are read from here on every start (every install is identical)
    # Query/title/tag/follow-up generation is off: each is one extra LLM call on the CPU,
    #   and query generation also breaks retrieval for code analysis.
    # Embedding one chunk per request, one request at a time: some Ollama versions (seen on 0.40.13, Windows)
    #   crash the runner when several inputs arrive together ("forcibly closed" during upload).
    # RAG template: the default template asks for [1]-style source numbers, which breaks the CWE format
    $ragTemplate = Get-Content -Raw -Encoding utf8 (Join-Path $PSScriptRoot "rag_template.txt")
    $ragTemplate = $ragTemplate.Replace("`r", "").Replace('"', "'")
    # Session key: kept fixed so logins survive recreating the container.
    # Generated randomly on the first run and stored on this machine (NOT part of the package).
    $keyFile = Join-Path $env:LOCALAPPDATA "OfflineSentinel\webui_secret_key"
    if (-not (Test-Path $keyFile)) {
        New-Item -ItemType Directory -Force (Split-Path $keyFile) | Out-Null
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        [IO.File]::WriteAllText($keyFile, [Convert]::ToBase64String($bytes))
    }
    $secret = (Get-Content -Raw $keyFile).Trim()
    docker run -d --name $name -p "${Port}:8080" `
        -e "RAG_TEMPLATE=$ragTemplate" `
        -e "RAG_EMBEDDING_QUERY_PREFIX=Instruct: Find the document that explains the security vulnerability or malicious behavior in this code`nQuery: " `
        -e "WEBUI_SECRET_KEY=$secret" `
        -e ENABLE_PERSISTENT_CONFIG=false `
        -e ENABLE_RETRIEVAL_QUERY_GENERATION=false `
        -e ENABLE_TITLE_GENERATION=false `
        -e ENABLE_TAGS_GENERATION=false `
        -e ENABLE_FOLLOW_UP_GENERATION=false `
        -e ENABLE_AUTOCOMPLETE_GENERATION=false `
        --add-host=host.docker.internal:host-gateway `
        -e OLLAMA_BASE_URL=http://host.docker.internal:11434 `
        -e RAG_OLLAMA_BASE_URL=http://host.docker.internal:11434 `
        -e RAG_EMBEDDING_ENGINE=ollama `
        -e RAG_EMBEDDING_MODEL=qwen3-embedding:0.6b `
        -e CHUNK_SIZE=1000 `
        -e CHUNK_OVERLAP=150 `
        -e RAG_TOP_K=4 `
        -e RAG_EMBEDDING_BATCH_SIZE=1 `
        -e ENABLE_ASYNC_EMBEDDING=false `
        -e RAG_EMBEDDING_CONCURRENT_REQUESTS=1 `
        -e OFFLINE_MODE=true `
        -e HF_HUB_OFFLINE=1 `
        -e ENABLE_WEB_SEARCH=false `
        -e ENABLE_OPENAI_API=false `
        -e ENABLE_EVALUATION_ARENA_MODELS=false `
        -e ANONYMIZED_TELEMETRY=false `
        -e SCARF_NO_ANALYTICS=true `
        -e DO_NOT_TRACK=true `
        -v open-webui:/app/backend/data `
        --restart unless-stopped `
        $Image | Out-Null
}

Write-Host "Starting Open WebUI (the first start can take 1-2 minutes)..."
for ($i = 0; $i -lt 60; $i++) {
    try {
        Invoke-WebRequest -UseBasicParsing "http://localhost:$Port/health" -TimeoutSec 3 | Out-Null
        Write-Host "Ready: http://localhost:$Port"
        exit 0
    } catch { Start-Sleep -Seconds 5 }
}
Write-Host "Timed out. For logs: docker logs $name"
exit 1
