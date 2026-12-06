# OfflineSentinel: configures Open WebUI automatically (filter + model + settings) through its local API.
#
# Run AFTER you have (1) created your Open WebUI account and (2) created the knowledge base
# "OfflineSentinel-KB" and uploaded the 40 knowledge-base files. Then:
#
#   powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1
#
# It asks for your Open WebUI e-mail and password (sent only to http://localhost:3000, this computer) and:
#   1. adds (or updates) the "OfflineSentinel Static Pre-Scan" filter and switches it on
#   2. checks that the knowledge base exists and has all 40 documents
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
    [string]$FunctionId = "offlinesentinel_static_prescan"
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
$kbList = Api GET "/api/v1/knowledge/"
if ($kbList.items) { $kbList = $kbList.items }
$kb = @($kbList) | Where-Object { $_.name -eq $KnowledgeName } | Select-Object -First 1
if (-not $kb) {
    Fail ("Bilgi tabani '$KnowledgeName' bulunamadi. Once Open WebUI'de Calisma Alani -> Bilgi -> Olustur ile " +
          "'$KnowledgeName' olusturun ve knowledge-base\cwe + knowledge-base\malware klasorlerindeki 40 dosyayi yukleyin.")
}
Ok "Bilgi tabani bulundu: $($kb.name)"
$expected = @(Get-ChildItem (Join-Path $Root "knowledge-base\cwe"), (Join-Path $Root "knowledge-base\malware") -Filter *.md | ForEach-Object { $_.Name })
$uploaded = @()
function FileName($f) {
    if ($f.meta -and $f.meta.name) { return $f.meta.name }
    if ($f.filename) { return $f.filename }
    return $f.name
}
try {
    # Newer Open WebUI versions return the file list in pages (30 per page): read every page
    $seen = @{}
    for ($pg = 1; $pg -le 20; $pg++) {
        $page = Api GET "/api/v1/knowledge/$($kb.id)/files?page=$pg"
        if ($page.items) { $items = @($page.items) } else { $items = @($page) | Where-Object { $_ } }
        $new = 0
        foreach ($f in $items) { $n = FileName $f; if ($n -and -not $seen.ContainsKey($n)) { $seen[$n] = 1; $new++ } }
        if ($new -eq 0) { break }
        if ($page.total -and $seen.Count -ge [int]$page.total) { break }
    }
    $uploaded = @($seen.Keys)
} catch { }
if ($uploaded.Count -eq 0) {
    try {
        $kbFull = Api GET "/api/v1/knowledge/$($kb.id)"
        $uploaded = @($kbFull.files | ForEach-Object { FileName $_ })
    } catch { Warn "Bilgi tabanindaki dosyalar okunamadi: $(ErrText $_)" }
}
if ($uploaded.Count -gt 0) {
    $missing = @($expected | Where-Object { $uploaded -notcontains $_ })
    if ($missing.Count -eq 0) { Ok "Bilgi tabaninda $($expected.Count) dokumanin hepsi var" }
    else {
        Warn "Bilgi tabaninda $($expected.Count) dokumandan $($missing.Count) tanesi eksik:"
        $missing | ForEach-Object { Write-Host "           - $_" -ForegroundColor Yellow }
        Warn "Eksikleri Open WebUI'de bilgi tabanina yukleyin (tek tek yuklemek en guvenlisi), sonra bu betigi tekrar calistirin."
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
