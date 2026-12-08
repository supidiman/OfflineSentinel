# OfflineSentinel

**Group 6** · [English](#offlinesentinel) · [Türkçe](#offlinesentinel-türkçe)

**An offline, RAG-supported, agent-based system for detecting malicious code and zero-day vulnerabilities**

Team: **Furkan Tayyip Arfat** (Scripting Languages) · **Nehir Çelikel** (Secure Coding) · **Zeynep Büşra Yılmaz** (Secure Coding)

OfflineSentinel reads source code **without running it** and decides whether it is **CLEAN**, **VULNERABLE**
(a legitimate program with an exploitable mistake) or **MALICIOUS** (written to cause harm). Every finding has
a CWE number, a line number, a confidence level and a fix. Everything runs locally (a GPU is optional, the CPU is enough): no internet,
no commercial model, no cloud service.

## Project information

| | |
|---|---|
| **Group No** | 6 |
| **Members** | Furkan Tayyip Arfat (21118080742) · Nehir Çelikel (22118080087) · Zeynep Büşra Yılmaz (22118080076) |
| **Courses** | Secure Coding · Scripting Languages (joint group project) |
| **University** | Gazi University, Department of Computer Engineering |
| **License** | MIT, see [LICENSE](LICENSE) |

## Deliverables

- **[rag.zip](rag.zip)**: the RAG package: knowledge base (41 documents), static pre-scan filter, Ollama model
  definition, Open WebUI setup scripts (Windows + Linux/WSL), command-line RAG tool, examples and the tutorial.
- **[HOW_TO_IMPLEMENT.md](HOW_TO_IMPLEMENT.md)**: tutorial (Turkish): how the RAG is embedded with Ollama, how it is
  connected to the model, with example runs, for Windows + Open WebUI, Ollama only, and Ubuntu WSL.
- **[Project report](report/)**: architecture, components, evaluation and team contributions
  ([PDF](report/OfflineSentinel_Report.pdf), [Word](report/OfflineSentinel_Report.docx)).

## Quick start

Requirements: Windows 10/11, 12 GB RAM (16 GB recommended), [Ollama](https://ollama.com/download),
[Docker Desktop](https://www.docker.com/products/docker-desktop) (WSL 2), Python 3 (only for the tests and `tools/`).
Internet is needed **only** in step 1 (model download); everything after that runs offline.
Full step-by-step guide: **[INSTALL.md](INSTALL.md)**. Without Open WebUI or on Ubuntu WSL: **[HOW_TO_IMPLEMENT.md](HOW_TO_IMPLEMENT.md)** (`tools/rag_cli.py`).

```powershell
# in the project folder (Ollama and Docker Desktop open)
powershell -ExecutionPolicy Bypass -File .\setup\install.ps1          # 1. models + offlinesentinel + Open WebUI
```

2. In **http://localhost:3000** sign up (the first account is the admin).

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1  # 3. knowledge base + filter + model, automatic
```

Step 3 creates the knowledge base `OfflineSentinel-KB` and uploads the 41 documents (embedded on this computer
by Open WebUI with `qwen3-embedding:0.6b`), adds and enables the static pre-scan filter, creates the **OfflineSentinel** model (system prompt,
knowledge base, filter, Function Calling = Legacy, think = Off) and turns Rich Text Input off, through
Open WebUI's local API. (Manual alternative: INSTALL.md, Appendix B.)

**Use:** New Chat → model **OfflineSentinel** → paste the code → answer in ~5 s (GPU) or ~35 s (CPU):

```
VERDICT: VULNERABLE
Purpose: Parses a packet and copies the payload into a fixed buffer.
Findings:
- [CWE-787] line 10 — loop index bounded by an attacker-controlled length writes past buf[64] — confidence: high
Fix:
Check len < sizeof(buf) and use i < len.
```

Above the answer a status line shows the pre-scan (`OfflineSentinel pre-scan: VULNERABLE · 2 items`); under it, the
knowledge-base documents used. Use a new chat for every analysis.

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
 │ 27 CWE documents + 14 malware behavior documents, label-tagged chunks, top-4         │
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
| `setup/`, `model/` | Install and Open WebUI configuration scripts, RAG template, Modelfile, system prompt | Furkan, Nehir |
| `knowledge-base/cwe/` | 26 vulnerability documents + decision guide | Nehir |
| `knowledge-base/malware/` | 13 malicious behavior documents + decision guide | Zeynep |
| `tests/` | `rag_test.py` evaluation, 14 built-in + 31 hard cases | Zeynep, Nehir |
| `INSTALL.md` | Step-by-step installation for the evaluator | all |
| `tools/` | `rag_cli.py` (embed / search / analyze with Ollama, no Open WebUI), `make_rag_zip.py` (builds rag.zip) | Furkan |
| `HOW_TO_IMPLEMENT.md`, `rag.zip` | Tutorial and delivery package | all |
| `*.ps1` / `*.sh` | Windows and Linux/WSL versions of the setup scripts | Furkan |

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
| Same pipeline on the **CPU only** (`--cpu`, num_gpu 0), as on the evaluation machine | **VERDICT 41/42, CWE 42/42, line 22/22**, 36.4 s/analysis (Intel Core Ultra 9 185H, 22 threads) |
| After adding Nehir's CWE-601 (open redirect) document and Zeynep's 3 new cases (`v15`, `c07`, `m09`): 41-document RAG, 45 cases, GPU | **VERDICT 43/45, CWE 44/45, line 24/24**, retrieval top-4 34/34 (top-1 33/34), 4.8 s/analysis |

**Known limitation:** `builtin-12` (a correctly parameterized `LIKE ?` query with the wildcards inside the bound
value) is still reported as VULNERABLE by the 8B model, although the knowledge base and the pre-scan both say it is
safe. We did not tune further: making the model more lenient on SQL would risk missing real injections, and a
false alarm is the safer error for a security tool. The same applies to `c07` (a redirect whose target is checked
by an allowlist and a local-path check): the model calls it an open redirect. In the last run the model also wrote a
non-existent CWE number (`CWE-793`) for the `m01` backdoor, although its verdict and line were correct.

Test categories in `tests/cases/`: `v*` vulnerable (off-by-one, integer overflow, signed length, use-after-free,
format string through a logger, over-read, SSTI, SSRF, IDOR, command injection through wrappers, indirect LFI,
Node/Java injection, JWT without verification), `c*` tricky clean code (validated input, bounded copy, encrypted
backup tool, hashed login, safe download), `m*` malicious (header backdoor, install-hook stealer, dropper,
logic bomb, pickle exploit builder, obfuscated JS, Defender-off + download, shellcode loader).
Malicious samples use reserved addresses (`*.invalid`, documentation IP ranges) and harmless commands.

### Installation tests

| Machine | What was tested | Result |
|---|---|---|
| Furkan: Intel Core Ultra 9 185H, RTX 5050, 16 GB, Windows 11 | Fresh install from a clean clone of this repository: `install.ps1` → sign up → `configure_webui.ps1` | 40/40 documents uploaded and embedded automatically; analyses correct |
| Same machine, **offline** (airplane mode, after a restart) | Analyses (`v01` → VULNERABLE, `m01` → MALICIOUS with `MAL-backdoor.md` among the sources) and embedding all 40 documents into a new knowledge base | Everything worked without internet; no connection attempts in the Open WebUI log |
| Nehir: AMD Ryzen 7 7840HS, RTX 4060, 16 GB, Windows | Fresh install with the same three steps | Analyses correct (`v01` → VULNERABLE, CWE-787 line 10) |
| Ubuntu 26.04 on WSL 2, CPU only | Route C: `rag_cli.py index / search / analyze` | Same verdicts and identical retrieval scores as on Windows |
| Zeynep: AMD Ryzen AI 9 HX 370, RTX 5070, Windows | Fresh install | Analyses work. Ollama's runner crashed on the first embedding request after the model loaded, so some uploads failed; `configure_webui.ps1` now warms the model up before each upload and retries (see INSTALL.md → Troubleshooting) |

## Security of the system itself
- Analyzed code is never executed (no sandbox needed, nothing to escape from).
- Open WebUI runs with `OFFLINE_MODE`, web search off, telemetry off, persistent config off.
- The filter cannot crash a chat: on any internal error it passes the message through unchanged.

## License

MIT License, Copyright (c) 2026 Furkan Tayyip Arfat, Nehir Çelikel, Zeynep Büşra Yılmaz. See [LICENSE](LICENSE).

---

# OfflineSentinel (Türkçe)

**İnternetsiz çalışan, RAG destekli, ajan tabanlı zararlı kod ve sıfır gün açığı tespit sistemi**

Ekip: **Furkan Tayyip Arfat** (Betik Dilleri) · **Nehir Çelikel** (Güvenli Kodlama) · **Zeynep Büşra Yılmaz** (Güvenli Kodlama)

OfflineSentinel kaynak kodu **çalıştırmadan** okur ve kodun **CLEAN** (temiz), **VULNERABLE** (meşru bir program
ama istismar edilebilir bir hata içeriyor) veya **MALICIOUS** (zarar vermek için yazılmış) olduğuna karar verir.
Her bulgu bir CWE numarası, satır numarası, güven seviyesi ve düzeltme önerisi içerir. Her şey yerel olarak
çalışır (ekran kartı isteğe bağlı, işlemci yeterli): internet, ticari model veya bulut servisi kullanılmaz.

## Proje bilgileri

| | |
|---|---|
| **Grup No** | 6 |
| **Üyeler** | Furkan Tayyip Arfat (21118080742) · Nehir Çelikel (22118080087) · Zeynep Büşra Yılmaz (22118080076) |
| **Dersler** | Secure Coding · Scripting Languages (ortak grup projesi) |
| **Üniversite** | Gazi Üniversitesi, Bilgisayar Mühendisliği Bölümü |
| **Lisans** | MIT, bkz. [LICENSE](LICENSE) |

## Teslim dosyaları

- **[rag.zip](rag.zip)**: RAG paketi: bilgi tabanı (41 doküman), statik ön tarama filtresi, Ollama model tanımı,
  Open WebUI kurulum betikleri (Windows + Linux/WSL), komut satırı RAG aracı, örnekler ve tutorial.
- **[HOW_TO_IMPLEMENT.md](HOW_TO_IMPLEMENT.md)**: tutorial: RAG'ın Ollama ile nasıl embed edildiği ve modele nasıl
  bağlandığı, örnek çalıştırmalarla; Windows + Open WebUI, sadece Ollama ve Ubuntu WSL için.
- **[Proje raporu](report/)** (İngilizce): mimari, bileşenler, değerlendirme ve görev dağılımı
  ([PDF](report/OfflineSentinel_Report.pdf), [Word](report/OfflineSentinel_Report.docx)).

## Hızlı kurulum

Gereksinimler: Windows 10/11, 12 GB RAM (16 GB önerilir), [Ollama](https://ollama.com/download),
[Docker Desktop](https://www.docker.com/products/docker-desktop) (WSL 2), Python 3 (sadece testler ve `tools/` için).
İnternet **sadece** 1. adımda (model indirme) gerekir; sonrası tamamen internetsiz çalışır.
Ayrıntılı adım adım kurulum: **[INSTALL.md](INSTALL.md)**. Open WebUI olmadan veya Ubuntu WSL'de: **[HOW_TO_IMPLEMENT.md](HOW_TO_IMPLEMENT.md)** (`tools/rag_cli.py`).

```powershell
# proje klasöründe (Ollama ve Docker Desktop açık)
powershell -ExecutionPolicy Bypass -File .\setup\install.ps1          # 1. modeller + offlinesentinel + Open WebUI
```

2. **http://localhost:3000** adresinde hesap aç (ilk hesap yönetici olur).

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1  # 3. bilgi tabanı + filtre + model, otomatik
```

3. adım, Open WebUI'nin yerel API'si üzerinden `OfflineSentinel-KB` bilgi tabanını oluşturup 41 dokümanı yükler
(Open WebUI bunları bu bilgisayarda `qwen3-embedding:0.6b` ile embed eder), statik ön tarama filtresini ekleyip açar, **OfflineSentinel**
modelini oluşturur (sistem promptu, bilgi tabanı, filtre, Fonksiyon Çağırma = Legacy, think = Kapalı) ve
Zengin Metin Girişi'ni kapatır. (Elle yapmak için: INSTALL.md, Ek B.)

**Kullanım:** Yeni Sohbet → model **OfflineSentinel** → kodu yapıştır → cevap ~5 sn (GPU) veya ~35 sn (CPU) içinde gelir:

```
VERDICT: VULNERABLE
Purpose: Parses a packet and copies the payload into a fixed buffer.
Findings:
- [CWE-787] line 10 — loop index bounded by an attacker-controlled length writes past buf[64] — confidence: high
Fix:
Check len < sizeof(buf) and use i < len.
```

Cevabın üstünde ön taramanın durum satırı (`OfflineSentinel pre-scan: VULNERABLE · 2 items`), altında kullanılan
bilgi tabanı dokümanları görünür. Her analiz için yeni sohbet aç.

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
 │ 27 CWE dokümanı + 14 zararlı davranış dokümanı, etiketli parçalar, ilk 4 sonuç       │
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
| `setup/`, `model/` | Kurulum ve Open WebUI yapılandırma betikleri, RAG şablonu, Modelfile, sistem prompt | Furkan, Nehir |
| `knowledge-base/cwe/` | 26 açık dokümanı + karar rehberi | Nehir |
| `knowledge-base/malware/` | 13 zararlı davranış dokümanı + karar rehberi | Zeynep |
| `tests/` | `rag_test.py` değerlendirmesi, 14 hazır + 31 zor vaka | Zeynep, Nehir |
| `INSTALL.md` | Değerlendirici için adım adım kurulum | hepsi |
| `tools/` | `rag_cli.py` (Ollama ile embed / arama / analiz, Open WebUI'siz), `make_rag_zip.py` (rag.zip'i üretir) | Furkan |
| `HOW_TO_IMPLEMENT.md`, `rag.zip` | Tutorial ve teslim paketi | hepsi |
| `*.ps1` / `*.sh` | Kurulum betiklerinin Windows ve Linux/WSL sürümleri | Furkan |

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
| Aynı sistem **sadece CPU'da** (`--cpu`, num_gpu 0), değerlendirme makinesindeki gibi | **VERDICT 41/42, CWE 42/42, satır 22/22**, analiz başına 36.4 sn (Intel Core Ultra 9 185H, 22 iş parçacığı) |
| Nehir'in CWE-601 (açık yönlendirme) dokümanı ve Zeynep'in 3 yeni vakası (`v15`, `c07`, `m09`) eklendikten sonra: 41 dokümanlı RAG, 45 vaka, GPU | **VERDICT 43/45, CWE 44/45, satır 24/24**, arama ilk 4: 34/34 (ilk 1: 33/34), analiz başına 4.8 sn |

**Bilinen sınırlama:** `builtin-12` (joker karakterleri bağlanan değerin içinde olan, doğru parametrelenmiş bir
`LIKE ?` sorgusu), bilgi tabanı ve ön tarama güvenli olduğunu söylemesine rağmen 8B model tarafından hâlâ
VULNERABLE olarak raporlanıyor. Daha fazla ayar yapmadık: modeli SQL konusunda daha hoşgörülü yapmak gerçek
enjeksiyonları kaçırma riski doğurur; bir güvenlik aracı için yanlış alarm daha güvenli olan hatadır. Aynısı `c07` için de geçerli (hedefi izin listesi
ve yerel yol kontrolüyle doğrulanan bir yönlendirme): model bunu açık yönlendirme olarak raporluyor. Son
çalıştırmada model `m01` arka kapısı için kararı ve satırı doğru verdi ama var olmayan bir CWE numarası (`CWE-793`) yazdı.

`tests/cases/` içindeki test kategorileri: `v*` açıklı kodlar (off-by-one, integer overflow, işaretli uzunluk,
use-after-free, log fonksiyonu üzerinden format string, sınır dışı okuma, SSTI, SSRF, IDOR, sarmalayıcı fonksiyon
üzerinden komut enjeksiyonu, dolaylı LFI, Node/Java enjeksiyonu, imzası doğrulanmayan JWT), `c*` yanıltıcı temiz
kodlar (doğrulanmış girdi, sınırlı kopyalama, şifreli yedekleme aracı, hash'li giriş, güvenli dosya indirme),
`m*` zararlı kodlar (header arka kapısı, kurulum kancasında bilgi çalan kod, dropper, mantık bombası, pickle
exploit üreticisi, gizlenmiş JS, Defender kapatma + indirme, shellcode yükleyici). Zararlı örnekler ayrılmış
adresler (`*.invalid`, dokümantasyon IP aralıkları) ve zararsız komutlar kullanır.

### Kurulum testleri

| Bilgisayar | Ne test edildi | Sonuç |
|---|---|---|
| Furkan: Intel Core Ultra 9 185H, RTX 5050, 16 GB, Windows 11 | Bu deponun temiz bir klonundan sıfırdan kurulum: `install.ps1` → hesap aç → `configure_webui.ps1` | 40/40 doküman otomatik yüklenip embed edildi; analizler doğru |
| Aynı bilgisayar, **internetsiz** (uçak modu, yeniden başlatıldıktan sonra) | Analizler (`v01` → VULNERABLE, `m01` → MALICIOUS, kaynaklarda `MAL-backdoor.md`) ve 40 dokümanın yeni bir bilgi tabanına embed edilmesi | Hepsi internetsiz çalıştı; Open WebUI logunda bağlantı denemesi yok |
| Nehir: AMD Ryzen 7 7840HS, RTX 4060, 16 GB, Windows | Aynı üç adımla sıfırdan kurulum | Analizler doğru (`v01` → VULNERABLE, CWE-787 satır 10) |
| WSL 2 üzerinde Ubuntu 26.04, sadece CPU | Yol C: `rag_cli.py index / search / analyze` | Windows'la aynı kararlar, arama skorları birebir aynı |
| Zeynep: AMD Ryzen AI 9 HX 370, RTX 5070, Windows | Sıfırdan kurulum | Analizler çalışıyor. Ollama'nın çalıştırıcısı model yüklendikten sonraki ilk embed isteğinde çöktüğü için bazı yüklemeler başarısız oldu; `configure_webui.ps1` artık her yüklemeden önce modeli ısıtıp tekrar deniyor (INSTALL.md → Sorun giderme) |

## Sistemin kendi güvenliği
- Analiz edilen kod hiçbir zaman çalıştırılmaz (sandbox gerekmez, kaçılacak bir ortam yoktur).
- Open WebUI `OFFLINE_MODE` ile, web araması, telemetri ve kalıcı ayarlar kapalı olarak çalışır.
- Filtre bir sohbeti çökertemez: herhangi bir iç hatada mesajı değiştirmeden geçirir.

## Lisans

MIT Lisansı, Telif Hakkı (c) 2026 Furkan Tayyip Arfat, Nehir Çelikel, Zeynep Büşra Yılmaz. Bkz. [LICENSE](LICENSE).
