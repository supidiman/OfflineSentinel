# OfflineSentinel: configures Open WebUI automatically (filter + model + settings) through its local API.
#
# Run AFTER you have created your Open WebUI account (http://localhost:3000). Then:
#
#   powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1
#
# It asks for your Open WebUI e-mail and password (sent only to http://localhost:3000, this computer) and:
#   1. adds (or updates) the "OfflineSentinel Static Pre-Scan" filter and switches it on
#   2. creates the knowledge base "OfflineSentinel-KB" if needed and uploads the 41 documents one by one
#      (Open WebUI splits and embeds them with qwen3-embedding:0.6b on this computer); files already there are skipped
#   3. creates (or updates) the "OfflineSentinel" model: base model offlinesentinel:latest, system prompt,
#      knowledge base, filter, Function Calling = Legacy, think = off, unneeded capabilities off
#   4. turns off "Rich Text Input for Chat" for your account (pasted code keeps its blank lines)
# Running it again is safe: existing items are updated, nothing is duplicated.
param(
    [string]$Url = "http://localhost:3000",
    [string]$Email,
    [string]$Password,
    [string]$KnowledgeName = "OfflineSentinel-KB",
    [string]$ModelId = "offlinesentinel",
    [string]$ModelName = "OfflineSentinel",
    [string]$BaseModel = "offlinesentinel:latest",
    [string]$FunctionId = "offlinesentinel_static_prescan",
    [string]$OllamaUrl = "http://localhost:11434",
    [string]$EmbedModel = "qwen3-embedding:0.6b",
    [switch]$NoUpload   # do not upload missing knowledge-base files (check only)
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Url = $Url.TrimEnd("/")
$script:Headers = @{}

function Ok($m)   { Write-Host "  [OK]   $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [!]    $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "  [HATA] $m" -ForegroundColor Red; exit 1 }

function Api([string]$Method, [string]$Path, $Body = $null) {
    $p = @{ Uri = "$Url$Path"; Method = $Method; Headers = $script:Headers; TimeoutSec = 120; UseBasicParsing = $true }
    if ($null -ne $Body) {
        $json = $Body | ConvertTo-Json -Depth 30 -Compress
        $p.Body = [Text.Encoding]::UTF8.GetBytes($json)
        $p.ContentType = "application/json; charset=utf-8"
    }
    # Read the raw bytes and decode as UTF-8 ourselves (Windows PowerShell 5.1 would assume ISO-8859-1)
    $r = Invoke-WebRequest @p
    $text = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    # Assign first: in PowerShell 5.1 a piped JSON array would come back as ONE object
    $obj = ConvertFrom-Json $text
    return $obj
}

function ErrText($e) {
    try {
        $resp = $e.Exception.Response
        if ($null -eq $resp) { return $e.Exception.Message }
        $reader = New-Object IO.StreamReader($resp.GetResponseStream())
        $body = $reader.ReadToEnd()
        return "HTTP $([int]$resp.StatusCode): $body"
    } catch { return $e.Exception.Message }
}

function ReadUtf8([string]$Path) {
    if (-not (Test-Path $Path)) { Fail "Dosya bulunamadi: $Path" }
    return [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
}

Write-Host "`nOfflineSentinel - Open WebUI yapilandirmasi ($Url)`n" -ForegroundColor Cyan

# ---------------------------------------------------------------- 0. reachable?
try { Invoke-WebRequest -UseBasicParsing "$Url/health" -TimeoutSec 5 | Out-Null; Ok "Open WebUI calisiyor" }
catch { Fail "Open WebUI'ye ulasilamiyor ($Url). Once: .\setup\start_webui.ps1" }

# ---------------------------------------------------------------- 1. sign in
if (-not $Email) { $Email = Read-Host "Open WebUI e-posta" }
if (-not $Password) {
    $sec = Read-Host "Open WebUI sifre" -AsSecureString
    $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
try { $auth = Api POST "/api/v1/auths/signin" @{ email = $Email; password = $Password } }
catch { Fail "Giris basarisiz. E-posta/sifre dogru mu? ($(ErrText $_))" }
$script:Headers = @{ Authorization = "Bearer $($auth.token)" }
if ($auth.role -ne "admin") { Fail "Bu hesap yonetici (admin) degil. Open WebUI'de ilk olusturulan hesapla calistirin." }
Ok "Giris yapildi: $($auth.name) (admin)"

# ---------------------------------------------------------------- 2. base model in Ollama?
try {
    $models = Api GET "/api/models"
    $ids = @($models.data | ForEach-Object { $_.id })
    if ($ids -contains $BaseModel) { Ok "Temel model bulundu: $BaseModel" }
    else { Warn "Temel model '$BaseModel' Open WebUI'de gorunmuyor. Once: .\model\build_model.ps1 (Ollama acik olmali)" }
} catch { Warn "Model listesi alinamadi: $(ErrText $_)" }

# ---------------------------------------------------------------- 3. filter
$filterCode = ReadUtf8 (Join-Path $Root "filter\offlinesentinel_filter.py")
$existing = $null
try {
    $all = @(Api GET "/api/v1/functions/")
    # Reuse a filter that was added by hand earlier (any id), recognised by its title line
    $existing = $all | Where-Object { $_.id -eq $FunctionId -or $_.name -like "OfflineSentinel*" } | Select-Object -First 1
} catch { Warn "Fonksiyon listesi alinamadi: $(ErrText $_)" }
if ($existing) { $FunctionId = $existing.id }
$fForm = @{
    id = $FunctionId
    name = "OfflineSentinel Static Pre-Scan"
    content = $filterCode
    meta = @{ description = "Numbers code lines and adds an offline static security analysis report before the LLM"; manifest = @{} }
}
try {
    if ($existing) { Api POST "/api/v1/functions/id/$FunctionId/update" $fForm | Out-Null; Ok "Filtre guncellendi (id: $FunctionId)" }
    else { Api POST "/api/v1/functions/create" $fForm | Out-Null; Ok "Filtre eklendi (id: $FunctionId)" }
} catch { Fail "Filtre eklenemedi: $(ErrText $_)" }
$f = Api GET "/api/v1/functions/id/$FunctionId"
if ($f.type -and $f.type -ne "filter") { Warn "Fonksiyon turu '$($f.type)' gorunuyor (beklenen: filter)" }
if (-not $f.is_active) { Api POST "/api/v1/functions/id/$FunctionId/toggle" | Out-Null; Ok "Filtre acildi" } else { Ok "Filtre acik" }

# ---------------------------------------------------------------- 4. knowledge base
function FileName($f) {
    if ($f.meta -and $f.meta.name) { return $f.meta.name }
    if ($f.filename) { return $f.filename }
    return $f.name
}
function KbFiles($kbId) {
    $seen = @{}
    try {
        # Newer Open WebUI versions return the file list in pages (30 per page): read every page
        for ($pg = 1; $pg -le 20; $pg++) {
            $page = Api GET "/api/v1/knowledge/$kbId/files?page=$pg"
            if ($page.items) { $items = @($page.items) } else { $items = @($page) | Where-Object { $_ } }
            $new = 0
            foreach ($f in $items) { $n = FileName $f; if ($n -and -not $seen.ContainsKey($n)) { $seen[$n] = 1; $new++ } }
            if ($new -eq 0) { break }
            if ($page.total -and $seen.Count -ge [int]$page.total) { break }
        }
    } catch { }
    if ($seen.Count -eq 0) {
        try { (Api GET "/api/v1/knowledge/$kbId").files | ForEach-Object { $seen[(FileName $_)] = 1 } } catch { }
    }
    return @($seen.Keys)
}
function UploadFile([string]$Path, [string]$KbId) {
    # multipart/form-data by hand (Windows PowerShell 5.1 has no -Form).
    # metadata.knowledge_id: newer Open WebUI versions link the file to the knowledge base while processing it
    $boundary = [Guid]::NewGuid().ToString("N")
    $name = [IO.Path]::GetFileName($Path)
    $enc = [Text.Encoding]::UTF8
    $meta = '{"knowledge_id":"' + $KbId + '"}'
    $head = $enc.GetBytes("--$boundary`r`nContent-Disposition: form-data; name=`"metadata`"`r`n`r`n$meta`r`n" +
        "--$boundary`r`nContent-Disposition: form-data; name=`"file`"; filename=`"$name`"`r`nContent-Type: text/markdown`r`n`r`n")
    $tail = $enc.GetBytes("`r`n--$boundary--`r`n")
    $data = [IO.File]::ReadAllBytes($Path)
    $body = New-Object byte[] ($head.Length + $data.Length + $tail.Length)
    [Buffer]::BlockCopy($head, 0, $body, 0, $head.Length)
    [Buffer]::BlockCopy($data, 0, $body, $head.Length, $data.Length)
    [Buffer]::BlockCopy($tail, 0, $body, $head.Length + $data.Length, $tail.Length)
    # process in the foreground: the call returns after the file has been read and embedded
    $r = Invoke-WebRequest -UseBasicParsing -Uri "$Url/api/v1/files/?process=true&process_in_background=false" -Method POST `
        -Headers $script:Headers -ContentType "multipart/form-data; boundary=$boundary" -Body $body -TimeoutSec 600
    return ([Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json)
}

function OllamaPost([string]$Path, [string]$Json) {
    Invoke-WebRequest -UseBasicParsing -Uri "$OllamaUrl$Path" -Method POST -ContentType "application/json" `
        -Body ([Text.Encoding]::UTF8.GetBytes($Json)) -TimeoutSec 120 | Out-Null
}
function WarmEmbed {
    # On some machines the first request right after the embedding model is loaded crashes the Ollama runner,
    # and a crashed runner then fails every later request. So: load the model with a tiny request first,
    # and if that crashes, unload it (like "ollama stop") and load it again. Real documents go only to a warm model.
    for ($k = 1; $k -le 6; $k++) {
        try { OllamaPost "/api/embed" ('{"model":"' + $EmbedModel + '","input":"warm up","keep_alive":"10m"}'); return $true }
        catch {
            try { OllamaPost "/api/generate" ('{"model":"' + $EmbedModel + '","keep_alive":0}') } catch { }
            Start-Sleep -Seconds 2
        }
    }
    return $false
}

$kbList = Api GET "/api/v1/knowledge/"
if ($kbList.items) { $kbList = $kbList.items }
$kb = @($kbList) | Where-Object { $_.name -eq $KnowledgeName } | Select-Object -First 1
if ($kb) { Ok "Bilgi tabani bulundu: $($kb.name)" }
elseif ($NoUpload) { Fail "Bilgi tabani '$KnowledgeName' bulunamadi (Calisma Alani -> Bilgi -> Olustur)." }
else {
    try {
        $kb = Api POST "/api/v1/knowledge/create" @{
            name = $KnowledgeName
            description = "OfflineSentinel: 26 CWE vulnerability classes + decision guides + 13 malicious behaviours (offline RAG)"
        }
        Ok "Bilgi tabani olusturuldu: $($kb.name)"
    } catch { Fail "Bilgi tabani olusturulamadi: $(ErrText $_)" }
}

$expectedFiles = @(Get-ChildItem (Join-Path $Root "knowledge-base\cwe"), (Join-Path $Root "knowledge-base\malware") -Filter *.md | Sort-Object Name)
$expected = @($expectedFiles | ForEach-Object { $_.Name })
$uploaded = KbFiles $kb.id
$todo = @($expectedFiles | Where-Object { $uploaded -notcontains $_.Name })

if ($todo.Count -gt 0 -and -not $NoUpload) {
    if (-not (WarmEmbed)) { Warn "Embedding modeli ($EmbedModel) Ollama'da yuklenemedi; yukleme yine de denenecek." }
    Write-Host "  Yukleniyor: $($todo.Count) dokuman (her biri parcalara bolunup embed edilir, CPU'da birkac saniye surer)"
    $i = 0
    foreach ($f in $todo) {
        $i++
        $done = $false
        for ($try = 1; $try -le 4 -and -not $done; $try++) {
            try {
                WarmEmbed | Out-Null
                $file = UploadFile $f.FullName $kb.id
                $st = $null
                try { $st = (Api GET "/api/v1/files/$($file.id)/process/status").status } catch { }
                if ($st -eq "failed") { throw "dosya islenemedi (embedding hatasi)" }
                # Older versions need this call to link the file; newer ones already linked it (then it only reuses the chunks)
                Api POST "/api/v1/knowledge/$($kb.id)/file/add" @{ file_id = $file.id } | Out-Null
                $done = $true
                Write-Host ("  [{0,2}/{1}] {2}" -f $i, $todo.Count, $f.Name)
            } catch {
                $msg = ErrText $_
                # The upload may have linked the file already (newer Open WebUI) even if a later call failed
                if ((KbFiles $kb.id) -contains $f.Name) {
                    $done = $true; Write-Host ("  [{0,2}/{1}] {2}" -f $i, $todo.Count, $f.Name); break
                }
                if ($msg -match "[Dd]uplicate") { $done = $true; Write-Host ("  [{0,2}/{1}] {2} (zaten var)" -f $i, $todo.Count, $f.Name); break }
                Write-Host ("  [{0,2}/{1}] {2}: deneme {3}/4 basarisiz: {4}" -f $i, $todo.Count, $f.Name, $try, $msg) -ForegroundColor Yellow
                # A crashed Ollama runner stays registered and fails every later request instantly:
                # unload the embedding model (same as "ollama stop"); WarmEmbed reloads it before the next try
                try { OllamaPost "/api/generate" ('{"model":"' + $EmbedModel + '","keep_alive":0}') } catch { }
                Start-Sleep -Seconds 2
            }
        }
    }
    $uploaded = KbFiles $kb.id
}

if ($uploaded.Count -gt 0 -or $todo.Count -gt 0) {
    $missing = @($expected | Where-Object { $uploaded -notcontains $_ })
    if ($missing.Count -eq 0) { Ok "Bilgi tabaninda $($expected.Count) dokumanin hepsi var" }
    else {
        Warn "Bilgi tabaninda $($expected.Count) dokumandan $($missing.Count) tanesi eksik:"
        $missing | ForEach-Object { Write-Host "           - $_" -ForegroundColor Yellow }
        Warn ("Betigi tekrar calistirin (sadece eksikleri yukler). Embed hatasi suruyorsa Ollama'yi yeniden baslatin; " +
              "INSTALL.md -> Sorun giderme.")
    }
}

# ---------------------------------------------------------------- 5. model
$system = ReadUtf8 (Join-Path $Root "model\system_prompt.md")
$knowledgeRef = @{ id = $kb.id; name = $kb.name; description = "$($kb.description)"; type = "collection" }
$modelForm = @{
    id = $ModelId
    base_model_id = $BaseModel
    name = $ModelName
    meta = @{
        profile_image_url = "/static/favicon.png"
        description = "Offline code security analysis: CLEAN / VULNERABLE / MALICIOUS with CWE, line and fix (RAG + static pre-scan)"
        capabilities = @{
            file_context = $true; vision = $false; file_upload = $true; web_search = $false
            image_generation = $false; code_interpreter = $false; terminal = $false
            citations = $true; status_updates = $true; memory = $false; builtin_tools = $false
        }
        knowledge = @($knowledgeRef)
        filterIds = @($FunctionId)
    }
    params = @{ system = $system; function_calling = "legacy"; think = $false }
    is_active = $true
}
$modelExists = $false
try { $m = Api GET "/api/v1/models/model?id=$ModelId"; if ($m -and $m.id) { $modelExists = $true } } catch { }
try {
    if ($modelExists) { Api POST "/api/v1/models/model/update" $modelForm | Out-Null; Ok "Model guncellendi: $ModelName" }
    else { Api POST "/api/v1/models/create" $modelForm | Out-Null; Ok "Model olusturuldu: $ModelName" }
} catch { Fail "Model kaydedilemedi: $(ErrText $_)" }

# ---------------------------------------------------------------- 6. rich text input off (per user)
try {
    $settings = Api GET "/api/v1/users/user/settings"
    if (-not $settings) { $settings = [pscustomobject]@{} }
    if (-not $settings.ui) { $settings | Add-Member -NotePropertyName ui -NotePropertyValue ([pscustomobject]@{}) -Force }
    $settings.ui | Add-Member -NotePropertyName richTextInput -NotePropertyValue $false -Force
    Api POST "/api/v1/users/user/settings/update" $settings | Out-Null
    Ok "Zengin Metin Girisi kapatildi (bu hesap icin)"
} catch { Warn "Zengin Metin Girisi otomatik kapatilamadi: Ayarlar -> Arayuz -> 'Sohbet icin Zengin Metin Girisi' kapali yapin." }

# ---------------------------------------------------------------- 7. verify
Write-Host "`nKontrol:" -ForegroundColor Cyan
$m = Api GET "/api/v1/models/model?id=$ModelId"
$checks = @(
    @("Temel model",         ($m.base_model_id -eq $BaseModel),               $m.base_model_id),
    @("Sistem promptu",      ($m.params.system -like "*VERDICT*"),            "$(([string]$m.params.system).Length) karakter"),
    @("Fonksiyon Cagirma",   ($m.params.function_calling -eq "legacy"),       $m.params.function_calling),
    @("think",               ($m.params.think -eq $false),                    $m.params.think),
    @("Bilgi tabani",        (@($m.meta.knowledge | Where-Object { $_.id -eq $kb.id }).Count -eq 1), (@($m.meta.knowledge | ForEach-Object { $_.name }) -join ", ")),
    @("Filtre",              (@($m.meta.filterIds) -contains $FunctionId),    (@($m.meta.filterIds) -join ", "))
)
$bad = 0
foreach ($c in $checks) {
    if ($c[1]) { Ok ("{0,-18} {1}" -f $c[0], $c[2]) } else { Warn ("{0,-18} beklenmeyen deger: {1}" -f $c[0], $c[2]); $bad++ }
}
if ($bad -gt 0) { Warn "$bad ayar beklenen degerde degil: INSTALL.md 6. adimdaki tabloya gore elle duzeltin." }

Write-Host "`nHazir. Tarayicida sayfayi yenileyin (F5) -> Yeni Sohbet -> model: $ModelName -> kodu yapistirin." -ForegroundColor Green
Write-Host "Deneme: tests\cases\v01_packet_offbyone.c icerigi -> beklenen 'VERDICT: VULNERABLE'`n"
