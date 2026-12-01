# OfflineSentinel

[English](#offlinesentinel) · [Türkçe](#offlinesentinel-türkçe)

**An offline, RAG-supported, agent-based system for detecting malicious code and zero-day vulnerabilities**

Team: **Furkan Arfat** (Scripting Languages) · **Nehir Çelikel** (Secure Coding) · **Zeynep Büşra Yılmaz** (Secure Coding)

OfflineSentinel reads source code **without running it** and decides whether it is **CLEAN**, **VULNERABLE**
(a legitimate program with an exploitable mistake) or **MALICIOUS** (written to cause harm). Every finding has
a CWE number, a line number, a confidence level and a fix. Everything runs locally on the CPU: no internet,
no commercial model, no cloud service.

## How it works

```
 Code pasted in Open WebUI
          │
          ▼
 ┌───────────────────────── 1. Static pre-scan filter (filter/) ─────────────────────────┐
 │ numbers the lines · 80+ rules (C, Python, JS, PHP, Java, shell, PowerShell)             │
 │ taint / data-flow analysis (Python AST; inter-procedural regex flow for C/JS/PHP/Java)  │
 │ C memory heuristics (use-after-free, double free, NULL, signed lengths, loop bounds)    │
 │ malicious behavior chains (reverse shell, ransomware, dropper, theft, backdoor...)      │
 │ static de-obfuscation (base64/hex/zlib/rot13, never executed) · safe-pattern detection │
 └───────────────────────────────────────────────┬────────────────────────────────────────┘
                                                 ▼
 ┌──────────────── 2. RAG (Open WebUI Knowledge, qwen3-embedding:0.6b) ────────────────┐
 │ 26 CWE documents + 14 malware behavior documents, label-tagged chunks, top-4         │
 └───────────────────────────────────────────────┬─────────────────────────────────────┘
                                                 ▼
 ┌──────────────────────── 3. qwen3:8b (Ollama, "offlinesentinel") ───────────────────┐
 │ system prompt with VERDICT definitions, safe patterns, report-handling rules         │
 │ → VERDICT · Purpose · Findings [CWE, line, confidence] · Fix                         │
 └────────────────────────────────────────────────────────────────────────────────────┘
```

**Why this can find zero-days:** a zero-day is new code, but almost always a new disguise of a known
**class** (an unchecked length, input reaching a command, a hidden network channel). The filter tracks where
external data flows instead of matching signatures; the knowledge base teaches the model each class with a
"Zero-day hint" section; the model reasons about what the rules cannot see (logic bugs, authorization, intent).
Each layer covers the blind spots of the others.

## Repository

| Folder | Content | Owner |
|---|---|---|
| `filter/` | Static pre-scan as an Open WebUI Filter (standard library only) | Furkan |
| `setup/`, `model/` | Open WebUI start script, RAG template, Modelfile, system prompt | Furkan, Nehir |
| `knowledge-base/cwe/` | 26 vulnerability documents + decision guide | Nehir |
| `knowledge-base/malware/` | 14 malicious behavior documents + decision guide | Zeynep |
| `tests/` | `rag_test.py` evaluation, 14 built-in + 28 hard cases | Zeynep, Nehir |
| `INSTALL.md` | Step-by-step installation for the evaluator | all |

## Evaluation

```powershell
python -I tests\rag_test.py --tool-only             # static filter only, no Ollama needed (seconds)
python -I tests\rag_test.py --llm --static          # full pipeline as in Open WebUI (GPU)
python -I tests\rag_test.py --llm --static --cpu    # same on the CPU (as on the evaluator's machine)
```

| Measurement | Result |
|---|---|
| RAG + LLM without filter, 14 built-in tests (earlier English version, see `results_openwebui_en.txt`) | VERDICT 13/14, CWE 14/14, 3.2 s/analysis (GPU) |
| Static filter alone, 14 built-in + 28 hard cases | verdict 38/42 (the remaining 4 are logic/intent cases for the LLM) |
| Full pipeline (filter + 40-document RAG + LLM), 42 cases, GPU (RTX 5050), first run | **VERDICT 40/42, CWE 40/42**, retrieval top-4 31/32, 4.9 s/analysis |
| After fixing the analyzed errors (safe-pattern rule, C format-string flow, test expectations), GPU | **VERDICT 41/42, CWE 42/42, line 22/22**, retrieval top-4 32/32, 4.9 s/analysis |
| Same pipeline on the **CPU only** (`--cpu`, num_gpu 0), as on the evaluation machine | **VERDICT 41/42, CWE 42/42, line 22/22**, 36.4 s/analysis (CPU: _fill in_) |

**Known limitation:** `builtin-12` (a correctly parameterized `LIKE ?` query with the wildcards inside the bound
value) is still reported as VULNERABLE by the 8B model, although the knowledge base and the pre-scan both say it is
safe. We did not tune further: making the model more lenient on SQL would risk missing real injections, and a
false alarm is the safer error for a security tool.

Test categories in `tests/cases/`: `v*` vulnerable (off-by-one, integer overflow, signed length, use-after-free,
format string through a logger, over-read, SSTI, SSRF, IDOR, command injection through wrappers, indirect LFI,
Node/Java injection, JWT without verification), `c*` tricky clean code (validated input, bounded copy, encrypted
backup tool, hashed login, safe download), `m*` malicious (header backdoor, install-hook stealer, dropper,
logic bomb, pickle exploit builder, obfuscated JS, Defender-off + download, shellcode loader).
Malicious samples use reserved addresses (`*.invalid`, documentation IP ranges) and harmless commands.

## Security of the system itself
- Analyzed code is never executed (no sandbox needed, nothing to escape from).
- Open WebUI runs with `OFFLINE_MODE`, web search off, telemetry off, persistent config off.
- The filter cannot crash a chat: on any internal error it passes the message through unchanged.

---

# OfflineSentinel (Türkçe)

**İnternetsiz çalışan, RAG destekli, ajan tabanlı zararlı kod ve sıfır gün açığı tespit sistemi**

Ekip: **Furkan Arfat** (Betik Dilleri) · **Nehir Çelikel** (Güvenli Kodlama) · **Zeynep Yılmaz** (Güvenli Kodlama)

OfflineSentinel kaynak kodu **çalıştırmadan** okur ve kodun **CLEAN** (temiz), **VULNERABLE** (meşru bir program
ama istismar edilebilir bir hata içeriyor) veya **MALICIOUS** (zarar vermek için yazılmış) olduğuna karar verir.
Her bulgu bir CWE numarası, satır numarası, güven seviyesi ve düzeltme önerisi içerir. Her şey yerel olarak
CPU üzerinde çalışır: internet, ticari model veya bulut servisi kullanılmaz.

## Nasıl çalışır

```
 Open WebUI'ye yapıştırılan kod
          │
          ▼
 ┌──────────────────────── 1. Statik ön tarama filtresi (filter/) ─────────────────────────┐
 │ satırları numaralar · 80+ kural (C, Python, JS, PHP, Java, shell, PowerShell)             │
 │ taint / veri akışı analizi (Python AST; C/JS/PHP/Java için fonksiyonlar arası akış)       │
 │ C bellek sezgileri (use-after-free, double free, NULL, işaretli uzunluk, döngü sınırı)    │
 │ zararlı davranış zincirleri (reverse shell, fidye yazılımı, dropper, hırsızlık, arka kapı)│
 │ statik şifre çözme (base64/hex/zlib/rot13, asla çalıştırılmaz) · güvenli kalıp tespiti   │
 └───────────────────────────────────────────────┬──────────────────────────────────────────┘
                                                 ▼
 ┌──────────────── 2. RAG (Open WebUI Bilgi, qwen3-embedding:0.6b) ────────────────────┐
 │ 26 CWE dokümanı + 14 zararlı davranış dokümanı, etiketli parçalar, ilk 4 sonuç       │
 └───────────────────────────────────────────────┬─────────────────────────────────────┘
                                                 ▼
 ┌──────────────────────── 3. qwen3:8b (Ollama, "offlinesentinel") ───────────────────┐
 │ VERDICT tanımları, güvenli kalıplar ve rapor kullanım kurallarını içeren sistem prompt│
 │ → VERDICT · Purpose · Findings [CWE, satır, güven] · Fix                             │
 └────────────────────────────────────────────────────────────────────────────────────┘
```

**Neden sıfır gün açığı bulabilir:** Sıfır gün açığı yeni bir koddur, ama neredeyse her zaman bilinen bir
**açık sınıfının** yeni bir kılığıdır (kontrol edilmeyen bir uzunluk, komuta ulaşan bir girdi, gizli bir ağ
kanalı). Filtre imza aramak yerine dışarıdan gelen verinin nereye aktığını izler; bilgi tabanı her açık sınıfını
"Zero-day hint" bölümüyle modele öğretir; model de kuralların göremediği şeyler hakkında akıl yürütür (mantık
hataları, yetkilendirme, niyet). Her katman diğerlerinin kör noktalarını kapatır.

## Depo yapısı

| Klasör | İçerik | Sorumlu |
|---|---|---|
| `filter/` | Open WebUI Filter olarak statik ön tarama (sadece standart kütüphane) | Furkan |
| `setup/`, `model/` | Open WebUI başlatma betiği, RAG şablonu, Modelfile, sistem prompt | Furkan, Nehir |
| `knowledge-base/cwe/` | 26 açık dokümanı + karar rehberi | Nehir |
| `knowledge-base/malware/` | 14 zararlı davranış dokümanı + karar rehberi | Zeynep |
| `tests/` | `rag_test.py` değerlendirmesi, 14 hazır + 28 zor vaka | Zeynep, Nehir |
| `INSTALL.md` | Değerlendirici için adım adım kurulum | hepsi |

## Değerlendirme

```powershell
python -I tests\rag_test.py --tool-only             # sadece statik filtre, Ollama gerekmez (saniyeler)
python -I tests\rag_test.py --llm --static          # Open WebUI'deki gibi tam sistem (GPU)
python -I tests\rag_test.py --llm --static --cpu    # aynısı sadece CPU'da (değerlendirme makinesindeki gibi)
```

| Ölçüm | Sonuç |
|---|---|
| Filtresiz RAG + LLM, 14 hazır test (önceki İngilizce sürüm, bkz. `results_openwebui_en.txt`) | VERDICT 13/14, CWE 14/14, analiz başına 3.2 sn (GPU) |
| Sadece statik filtre, 14 hazır + 28 zor vaka | karar 38/42 (kalan 4 vaka LLM'in karar vermesi gereken mantık/niyet vakaları) |
| Tam sistem (filtre + 40 dokümanlı RAG + LLM), 42 vaka, GPU (RTX 5050), ilk çalıştırma | **VERDICT 40/42, CWE 40/42**, arama ilk 4: 31/32, analiz başına 4.9 sn |
| İncelenen hatalar düzeltildikten sonra (güvenli kalıp kuralı, C format string akışı, test beklentileri), GPU | **VERDICT 41/42, CWE 42/42, satır 22/22**, arama ilk 4: 32/32, analiz başına 4.9 sn |
| Aynı sistem **sadece CPU'da** (`--cpu`, num_gpu 0), değerlendirme makinesindeki gibi | **VERDICT 41/42, CWE 42/42, satır 22/22**, analiz başına 36.4 sn |

**Bilinen sınırlama:** `builtin-12` (joker karakterleri bağlanan değerin içinde olan, doğru parametrelenmiş bir
`LIKE ?` sorgusu), bilgi tabanı ve ön tarama güvenli olduğunu söylemesine rağmen 8B model tarafından hâlâ
VULNERABLE olarak raporlanıyor. Daha fazla ayar yapmadık: modeli SQL konusunda daha hoşgörülü yapmak gerçek
enjeksiyonları kaçırma riski doğurur; bir güvenlik aracı için yanlış alarm daha güvenli olan hatadır.

`tests/cases/` içindeki test kategorileri: `v*` açıklı kodlar (off-by-one, integer overflow, işaretli uzunluk,
use-after-free, log fonksiyonu üzerinden format string, sınır dışı okuma, SSTI, SSRF, IDOR, sarmalayıcı fonksiyon
üzerinden komut enjeksiyonu, dolaylı LFI, Node/Java enjeksiyonu, imzası doğrulanmayan JWT), `c*` yanıltıcı temiz
kodlar (doğrulanmış girdi, sınırlı kopyalama, şifreli yedekleme aracı, hash'li giriş, güvenli dosya indirme),
`m*` zararlı kodlar (header arka kapısı, kurulum kancasında bilgi çalan kod, dropper, mantık bombası, pickle
exploit üreticisi, gizlenmiş JS, Defender kapatma + indirme, shellcode yükleyici). Zararlı örnekler ayrılmış
adresler (`*.invalid`, dokümantasyon IP aralıkları) ve zararsız komutlar kullanır.

## Sistemin kendi güvenliği
- Analiz edilen kod hiçbir zaman çalıştırılmaz (sandbox gerekmez, kaçılacak bir ortam yoktur).
- Open WebUI `OFFLINE_MODE` ile, web araması, telemetri ve kalıcı ayarlar kapalı olarak çalışır.
- Filtre bir sohbeti çökertemez: herhangi bir iç hatada mesajı değiştirmeden geçirir.
