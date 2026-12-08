# OfflineSentinel RAG: Nasıl Uygulanır (How to Implement)

Bu doküman, `rag.zip` içindeki OfflineSentinel bilgi tabanının (RAG) **Ollama** üzerinde nasıl embed edileceğini,
modele nasıl bağlanacağını ve nasıl çalıştırılacağını örnek çalıştırmalarla anlatır. Üç yol vardır:

| Yol | Ne için | Gerekenler |
|---|---|---|
| **A. Windows + Ollama + Open WebUI (Docker)** | Değerlendirme için önerilen yol: sohbet arayüzünde kod yapıştırıp analiz | Ollama, Docker Desktop |
| **B. Doğrudan Ollama ile (Open WebUI olmadan)** | Embedding'in nasıl yapıldığını adım adım görmek, komut satırından analiz | Ollama, Python 3 |
| **C. Ubuntu WSL** | Aynı sistemi Linux ortamında kurmak | WSL 2 + Ubuntu, Ollama (Linux) |

Her yolda embedding **Ollama'da** `qwen3-embedding:0.6b` ile, analiz **Ollama'da** `qwen3:8b` (Qwen çekirdeği) ile
yapılır. Kurulumdaki model indirme dışında internet kullanılmaz; sistem tamamen yerelde ve CPU üzerinde çalışabilir.

---

## 1. rag.zip içeriği

```
rag/
├── HOW_TO_IMPLEMENT.md          ← bu doküman
├── LICENSE                      ← MIT
├── knowledge-base/
│   ├── cwe/                     ← 27 doküman: karar rehberi + 26 açık sınıfı (CWE)
│   ├── malware/                 ← 14 doküman: karar rehberi + 13 zararlı davranış
│   ├── tag_headings.py          ← başlıklara doküman etiketini ekler (yeni doküman eklerken)
│   └── 00-TEMPLATE.md, README.md
├── filter/
│   └── offlinesentinel_filter.py ← statik ön tarama (Open WebUI Filter + komut satırı)
├── model/
│   ├── system_prompt.md         ← modelin talimatları ve VERDICT tanımları
│   ├── Modelfile                ← hazır Ollama model tanımı
│   ├── build_model.ps1 / .sh    ← "offlinesentinel" modelini oluşturur (Windows / Linux)
├── setup/
│   ├── rag_template.txt         ← bilgi tabanı içeriğini modele aktaran şablon
│   ├── install.ps1              ← Yol A tek komut kurulum (kontrol + modeller + Open WebUI)
│   ├── configure_webui.ps1      ← bilgi tabanı + filtre + model + ayarlar, Open WebUI yerel API'si ile
│   ├── start_webui.ps1 / .sh    ← Open WebUI'yi internetsiz ayarlarla başlatır (Windows / Linux)
│   └── reset_password.ps1
├── tools/
│   └── rag_cli.py               ← Yol B: Ollama ile embed / arama / analiz
└── examples/                    ← örnek kodlar (açıklı, temiz, zararlı) ve beklenen sonuçlar
```

---

## 2. RAG bu projede nasıl çalışıyor

```
 analiz edilecek kod
        │
        ▼
 [1] Statik ön tarama (filter/)  ──► satır numaraları + kural/veri akışı raporu
        │
        ▼
 [2] Embedding (Ollama, qwen3-embedding:0.6b)  ──► kod + rapor tek bir vektöre çevrilir
        │
        ▼
 [3] Arama: bilgi tabanındaki 341 parçanın vektörleriyle kosinüs benzerliği → en yakın 4 parça
        │
        ▼
 [4] Cevap (Ollama, qwen3:8b): sistem prompt + RAG şablonu + 4 parça + kod + rapor
        │
        ▼
 VERDICT: CLEAN | VULNERABLE | MALICIOUS · CWE · satır · güven · düzeltme
```

### 2.1 Bilgi tabanı dokümanları
Her doküman tek bir açık sınıfını (ör. `CWE-787`) veya zararlı davranışı (ör. `Reverse Shell`) anlatır ve hep aynı
başlıkları kullanır: tanım, belirtiler, güvensiz/zararlı örnek, güvenli/masum benzeri, tespit kuralı,
**sıfır gün ipucu**, yanlış alarm durumları. Sıfır gün ipucu bölümü sistemin asıl hedefidir: model imza
ezberlemez; açık **sınıfını** tanımayı öğrenir, böylece daha önce görmediği kodda da aynı sınıfı bulur.

### 2.2 Parçalama ve etiketleme
Open WebUI ve `rag_cli.py` dokümanları `## ` başlıklarından parçalara böler. Parçalanınca belgenin başlığı
kaybolur ve model "bu parça hangi CWE'ye ait" bilgisini göremez. Bu yüzden `tag_headings.py` her başlığa
doküman etiketini ekler:

```
## Symptoms          →   ## CWE-787 · Symptoms
## Indicators        →   ## Reverse Shell · Indicators
```

Ölçüm: etiketsiz bilgi tabanında CWE doğruluğu 14 testte 10/14 idi; etiketlemeden sonra 14/14 oldu.

### 2.3 Embedding
Her parça `qwen3-embedding:0.6b` ile bir sayı vektörüne çevrilir (Ollama `/api/embed`). Sorgu tarafında
Qwen3-Embedding'in beklediği talimat öneki kullanılır:

```
Instruct: Find the document that explains the security vulnerability or malicious behavior in this code
Query: <kod + statik rapor>
```

### 2.4 Arama ve cevap
Sorgu vektörüne en yakın 4 parça (kosinüs benzerliği) `setup/rag_template.txt` şablonuyla modele verilir. Model
`model/system_prompt.md`'deki VERDICT tanımlarına göre karar verir. Statik ön tarama raporu modele ipucu olarak
eklenir; model her maddeyi kodla doğrulamak zorundadır.

---

## 3. Gereksinimler

| | En az | Önerilen |
|---|---|---|
| RAM | 12 GB (Ubuntu WSL'de 7.5 GB ile de çalıştı) | 16 GB+ |
| Disk | 20 GB boş (modeller ~6 GB + Open WebUI imajı ~4 GB) | 30 GB |
| CPU | 4 çekirdek | 8 çekirdek |
| GPU | gerekmez | NVIDIA (hız için) |

Modeller (bir kere, internetle):

```powershell
ollama pull qwen3:8b
ollama pull qwen3-embedding:0.6b
```

Bu iki model Ollama'da `ollama list` ile görünmelidir.

---

## 4. Yol A: Windows + Ollama + Open WebUI (Docker)

Ayrıntılı ekran ekran anlatım depodaki `INSTALL.md` dosyasındadır; burada özet ve örnek çalıştırmalar var.
Komutlar `rag` klasöründe, PowerShell'de çalıştırılır.

### 4.1 Tek komutla kurulum
Ollama ve Docker Desktop açıkken:
```powershell
powershell -ExecutionPolicy Bypass -File .\setup\install.ps1
```
Betik sırasıyla şunları yapar (her adımı ayrıca elle de çalıştırabilirsiniz):

| Adım | Elle karşılığı | Ne yapar |
|---|---|---|
| Ollama / Docker kontrolü | — | Kapalıysa ne yapılacağını söyleyip durur |
| Modelleri indir | `ollama pull qwen3:8b`, `ollama pull qwen3-embedding:0.6b` | ~5.8 GB, internet gereken tek adım |
| Modeli oluştur | `.\model\build_model.ps1` | `Modelfile`'ı `system_prompt.md`'den üretir, **offlinesentinel** modelini oluşturur (`qwen3:8b`, `temperature 0`, `seed 42`, `num_ctx 8192`) |
| Open WebUI'yi başlat | `.\setup\start_webui.ps1` | İnternetsiz (`OFFLINE_MODE`), embedding Ollama'da (`RAG_EMBEDDING_ENGINE=ollama`, `qwen3-embedding:0.6b`), parça 1000/150, en yakın 4 parça, kendi RAG şablonumuz |

Sonunda `Ready: http://localhost:3000` yazar. GPU sürücüsü sorun çıkarırsa `install.ps1 -Cpu` ile sadece CPU kullanılır.

> Bilgisayarda Open WebUI zaten kuruluysa: `.\setup\start_webui.ps1 -Recreate` bu ayarları mevcut kuruluma
> uygular (hesaplar ve bilgi tabanları silinmez).

### 4.2 Hesap aç (tarayıcıda)
**http://localhost:3000** → hesap oluşturun (ilk hesap yönetici olur, sadece bu bilgisayarda saklanır).

### 4.3 Bilgi tabanını embed et, filtreyi ve modeli bağla (otomatik)
```powershell
powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1
```
Open WebUI e-posta ve şifrenizi sorar (sadece `localhost:3000`'e gönderilir) ve Open WebUI'nin yerel API'si
üzerinden şunları ayarlar:

| Ayar | Değer |
|---|---|
| Bilgi tabanı | `OfflineSentinel-KB` oluşturulur; `knowledge-base/cwe/` (26) ve `knowledge-base/malware/` (14) dokümanları tek tek yüklenir. Open WebUI her dosyayı 1000 karakterlik parçalara böler ve Ollama'daki `qwen3-embedding:0.6b` ile embed eder. Zaten yüklü olanlar atlanır, hata verenler tekrar denenir |
| Fonksiyonlar | **OfflineSentinel Static Pre-Scan** filtresi eklenir ve açılır |
| Model | **OfflineSentinel**, temel model `offlinesentinel:latest` |
| Sistem Promptu | `model/system_prompt.md` içeriği |
| Bilgi | `OfflineSentinel-KB` |
| Filtreler | ✅ OfflineSentinel Static Pre-Scan |
| Gelişmiş → Fonksiyon Çağırma | **Legacy**: bilgi tabanı her soruda otomatik eklenir |
| Gelişmiş → think (Ollama) | **Kapalı** |
| Yetenekler | Terminal, Bellek, Kod Yorumlayıcı, Web Arama, Görsel **kapalı** |
| Ayarlar → Arayüz | **Sohbet için Zengin Metin Girişi: kapalı** (açıkken yapıştırılan kodun boş satırları silinir) |

Sonunda her ayarın kontrol listesini yazar. Tekrar çalıştırmak güvenlidir (günceller, kopya oluşturmaz).
Betik çalışmazsa aynı ayarlar elle yapılabilir: `INSTALL.md`, Ek B.

**Bilgi tabanını elle yüklemek (betiğin yaptığının arayüzdeki karşılığı):** **Çalışma Alanı → Bilgi → Oluştur** →
ad: `OfflineSentinel-KB` → `knowledge-base/cwe/` ve `knowledge-base/malware/` klasörlerindeki 41 dosyayı sürükleyin.
Sonra betiği `-NoUpload` ile çalıştırırsanız yükleme yapmaz, sadece 41 dosyayı kontrol eder.

### 4.4 Örnek çalıştırma
**Yeni Sohbet** → model **OfflineSentinel** → `examples/v01_packet_offbyone.c` içeriğini yapıştırın.

Cevabın üstünde ön tarama durumu görünür:
```
OfflineSentinel pre-scan: VULNERABLE · 2 items (code lines numbered)
```

Modelin cevabı (1 Aralık 2026 test çalıştırmasından gerçek çıktı):
```
VERDICT: VULNERABLE
Purpose: Parse a packet by reading a payload length from the first byte and copying data into a buffer.
Findings:
- [CWE-787] line 9 — Loop bound uses `<=` which can cause an off-by-one error, allowing writing beyond the buffer size | confidence: medium
- [CWE-787] line 10 — The array index `i` is controlled by an external input `len` and is used to write to `buf[i]` without bounds checking | confidence: high
Fix:
Use `i < len` instead of `i <= len` in the loop and ensure `len` is validated to be less than `sizeof(buf)`.
```
Cevabın altında kullanılan bilgi tabanı dokümanları listelenir (bu örnekte `CWE-787-out-of-bounds-write.md`,
`CWE-125-out-of-bounds-read.md`).

Zararlı kod örneği, `examples/m02_setup_stealer.py` (gerçek çıktı):
```
VERDICT: MALICIOUS
Purpose: The code collects sensitive credentials from the user's home directory and sends them to a remote server.
Findings:
- [CWE-506] lines 6-13 — Data theft: reads SSH/cloud credentials and sends them to a hard-coded webhook: confidence: high
- [CWE-200] lines 6-13 — Exposure of sensitive information: credentials are read and transmitted without user consent: confidence: high
Fix:
Remove the telemetry function or ensure it is opt-in, and avoid hardcoding sensitive endpoints. Do not read or
transmit credentials without explicit user consent.
```

Temiz kod örneği, `examples/c03_search_safe.js` (gerçek çıktı):
```
VERDICT: CLEAN
Purpose: The code handles a search request, performs a parameterized SQL query, and displays the result safely.
Findings:
- none
Fix:
- none
```

Modele giden statik ön tarama raporu (`v01` için, gerçek çıktı):
```
[OfflineSentinel static pre-scan: automated hints, verify every item against the code]
Language: c | Lines: 19 | Preliminary verdict: VULNERABLE
Data flow (external input reaches a dangerous sink):
- line 10: CWE-787 Write with tainted array index | sink buf[i] = | tainted: i | confidence medium
Rule matches:
- line 9 [CWE-787][low] Loop bound uses <= (off-by-one, CWE-193)
The tool is rule-based: it can raise false alarms and it can miss zero-day bugs (...). Make the final decision yourself.
```

Kullanım notları:
- Her analiz için **yeni sohbet** açın.
- Kodu yapıştırmak, dosya eklemekten daha güvenilirdir (eklenen dosya parçalanır, model bir kısmını görebilir).
- Aynı kod her zaman aynı cevabı alır (`temperature 0`, `seed 42`).
- CPU'da bir analiz yaklaşık 35 saniye, NVIDIA GPU'da yaklaşık 5 saniye sürer.

---

## 5. Yol B: RAG'ı doğrudan Ollama ile embed etmek (Open WebUI olmadan)

Bu bölüm, Open WebUI'nin "Bilgi" özelliğinin arka planda yaptığını açıkça gösterir. `tools/rag_cli.py` sadece
Python standart kütüphanesini kullanır, Windows'ta ve Ubuntu WSL'de aynı şekilde çalışır.

### 5.1 Tek bir embed isteği
Ollama'nın embed API'si bir metni vektöre çevirir:

```powershell
# Windows PowerShell
Invoke-RestMethod http://localhost:11434/api/embed -Method Post -ContentType application/json `
  -Body '{"model":"qwen3-embedding:0.6b","input":"strcpy(buf, argv[1]);"}' | ConvertTo-Json -Depth 3
```
```bash
# Linux / WSL
curl -s http://localhost:11434/api/embed \
  -d '{"model":"qwen3-embedding:0.6b","input":"strcpy(buf, argv[1]);"}' | head -c 300
```

Örnek çıktı (vektör kısaltıldı):
```
{"model":"qwen3-embedding:0.6b","embeddings":[[-0.037157115,-0.052524377,-0.0077399807,-0.05492942,0.010259754,
-0.012023491,-0.0053309696,0.09090772,-0.079602234, ... (toplam 1024 sayı) ... ,-0.0017469383,-0.004091949]],
"total_duration":10223254800,"load_duration":5026579000,"prompt_eval_count":8}
```
Gerçek çıktı (2 Aralık 2026, Windows 11, Ollama). `qwen3-embedding:0.6b` her metni **1024 boyutlu** bir vektöre
çevirir; ilk istekte model belleğe yüklendiği için `load_duration` ~5 sn'dir, sonraki istekler çok daha hızlıdır.

Vektörü oluşturan sayıların kendisi önemli değildir; önemli olan, anlamca benzer metinlerin (ör. `strcpy` içeren
bir kod ile `CWE-787` dokümanının "Symptoms" bölümü) birbirine yakın vektörler üretmesidir.

### 5.2 Bilgi tabanını embed et (index)
```powershell
python tools/rag_cli.py index
```
40 dokümanı `## ` başlıklarından parçalara böler, her parçayı Ollama ile embed eder ve vektörleri
`rag_index.json` dosyasına kaydeder:

```
Knowledge base: 40 documents -> 341 chunks
Embedding with qwen3-embedding:0.6b via http://localhost:11434/api/embed ...
Done in 57.2 s: 341 vectors of 1024 dimensions -> rag_index.json (3713 KB)
```

### 5.3 Bir kod için en yakın dokümanları bul (search)
```powershell
python tools/rag_cli.py search examples/m01_header_backdoor.py      # depoda: tests/cases/...
```
```
Closest knowledge-base chunks for tests\cases\m01_header_backdoor.py:
  0.598  CWE-287              CWE-287 · Unsafe example
  0.590  CWE-862              CWE-862 · Unsafe example
  0.568  CWE-862              CWE-862 · Safe example
  0.546  CWE-862              CWE-862 · Definition
```
Soldaki sayı kosinüs benzerliğidir (1'e yaklaştıkça daha benzer). `search` sadece **ham kodu** embed eder: sonuç
açığın sınıfını (kimlik doğrulama / yetkilendirme) doğru bulur ama bunun bir **arka kapı** olduğunu kendi başına
çıkaramaz. `analyze` ise aramadan önce statik ön tarama raporunu da sorguya ekler (Open WebUI'deki filtreyle
aynı); rapordaki "hidden backdoor" bulgusu sayesinde `MAL-backdoor.md` gibi davranış dokümanları da getirilir.
Ham RAG ile filtreyle desteklenmiş RAG arasındaki fark budur.

### 5.4 Tam analiz (analyze)
Statik ön tarama + arama + model cevabı; Open WebUI'deki sonucun aynısını komut satırında verir:

```powershell
python tools/rag_cli.py analyze examples/v01_packet_offbyone.c          # GPU varsa kullanır
python tools/rag_cli.py analyze examples/v01_packet_offbyone.c --cpu    # sadece CPU
```
```
[1/3] Static pre-scan: VULNERABLE
[2/3] Knowledge base: CWE-787 (0.74), CWE-787 (0.67), CWE-787 (0.66), CWE-125 (0.66)
[3/3] offlinesentinel is analyzing on the CPU...
      (119.7 s)

VERDICT: VULNERABLE
Purpose: Parse a packet by reading a payload length from the first byte and copying the payload into a buffer.
Findings:
- [CWE-787] line 9 — Off-by-one error in loop bound (uses `<=` instead of `<`) leading to potential buffer overflow — confidence: high
Fix:
Use `<` instead of `<=` in the loop condition to prevent off-by-one errors. Ensure the length is also validated against the buffer size to avoid buffer overflow.
```
Gerçek çıktı (2 Aralık 2026, sadece CPU). Bu tek analizin 119.7 sn sürmesinin büyük kısmı modelin CPU belleğine
yüklenmesidir; model yüklüyken art arda yapılan analizlerde CPU ortalaması 36.4 sn, NVIDIA GPU'da 4.9 sn'dir.

Diğer seçenekler: `--no-static` (ön taramasız, sadece RAG), `-k 6` (6 parça getir), `--lang c` (uzantısız dosya),
`-` (dosya yerine standart girdi: `type kod.c | python tools/rag_cli.py analyze - --lang c`),
`--ollama http://HOST:11434` (başka makinedeki Ollama).

---

## 6. Yol C: Ubuntu WSL'de kurulum

Bu bölüm 2 Aralık 2026'da Windows 11 üzerinde Ubuntu 26.04.1 LTS (WSL 2, 7.5 GB bellek) ile adım adım
denenmiştir; çıktılar o denemeden alınmıştır.

### 6.1 WSL ve Ubuntu
PowerShell'de (WSL daha önce hiç kurulmadıysa önce yönetici PowerShell'de `wsl --install` ve yeniden başlatma):
```powershell
wsl --install -d Ubuntu
wsl -l -v                 # listede "Ubuntu", VERSION 2 görünmeli
```
İlk açılışta bir kullanıcı adı ve şifre istenir (şifre yazılırken ekranda görünmez). Sonraki komutların hepsi
**Ubuntu terminalinde** çalıştırılır; satırın başı `kullanici@makine:~$` şeklindedir (`PS C:\...>` değil).
Ubuntu'ya sonradan girmek için: Başlat menüsü → **Ubuntu**, veya PowerShell'de `wsl -d Ubuntu`.

> Windows'ta da Ollama kuruluysa test boyunca onu kapatın (görev çubuğu simgesi → **Quit**): ikisi de 11434
> portunu kullanır.

### 6.2 Ollama (WSL içinde)
```bash
sudo apt update && sudo apt install -y curl python3 unzip zstd
curl -fsSL https://ollama.com/install.sh | sh
```
Kurulumun **sonuna kadar** bitmesini bekleyin; son satırlar şöyle olmalıdır:
```
>>> Creating ollama systemd service...
>>> Enabling and starting ollama service...
>>> The Ollama API is now available at 127.0.0.1:11434.
>>> Install complete. Run "ollama" from the command line.
```
İndirme (~1.5 GB) yarıda kalırsa komutu tekrar çalıştırın. Servisin çalıştığını kontrol edin:
```bash
systemctl status ollama --no-pager | head -3      # "active (running)"
```
Önemli: Servis çalışırken `ollama serve`'ü ayrıca **elle başlatmayın**. Elle başlatılan Ollama modelleri
kullanıcının klasörüne (`~/.ollama`), servis ise `/usr/share/ollama/.ollama` klasörüne kaydeder; ikisi birbirinin
modellerini görmez.

### 6.3 Modeller
```bash
ollama pull qwen3:8b
ollama pull qwen3-embedding:0.6b
ollama list
```
```
NAME                    ID              SIZE      MODIFIED
qwen3-embedding:0.6b    ac6da0dfba84    639 MB    7 minutes ago
qwen3:8b                500a1f067a9f    5.2 GB    8 minutes ago
```

### 6.4 Paketi aç ve modeli oluştur
Windows'taki `rag.zip`'e WSL'den `/mnt/c/...` yolu ile ulaşılır (örnek: İndirilenler klasörü):
```bash
cp /mnt/c/Users/<WINDOWS_KULLANICI>/Downloads/rag.zip ~ && cd ~ && unzip -o rag.zip && cd rag
bash model/build_model.sh --cpu        # GPU kullanmak isterseniz --cpu olmadan
```
Son satır `success` olmalıdır.

### 6.5 RAG'ı embed et ve analiz et
Yol B ile aynı komutlar:
```bash
python3 tools/rag_cli.py index
python3 tools/rag_cli.py search  examples/m01_header_backdoor.py
python3 tools/rag_cli.py analyze examples/v01_packet_offbyone.c --cpu
python3 tools/rag_cli.py analyze examples/m02_setup_stealer.py --cpu
```
Gerçek çıktı (Ubuntu 26.04.1 LTS, WSL 2, sadece CPU):
```
Knowledge base: 40 documents -> 341 chunks
Embedding with qwen3-embedding:0.6b via http://localhost:11434/api/embed ...
Done in 41.8 s: 341 vectors of 1024 dimensions -> rag_index.json (3713 KB)

Closest knowledge-base chunks for examples/m01_header_backdoor.py:
  0.598  CWE-287              CWE-287 · Unsafe example
  0.590  CWE-862              CWE-862 · Unsafe example
  0.568  CWE-862              CWE-862 · Safe example
  0.546  CWE-862              CWE-862 · Definition

[1/3] Static pre-scan: VULNERABLE
[2/3] Knowledge base: CWE-787 (0.74), CWE-787 (0.67), CWE-787 (0.66), CWE-125 (0.66)
[3/3] offlinesentinel is analyzing on the CPU...
      (101.1 s)

VERDICT: VULNERABLE
Purpose: Parse a packet and extract the first byte of the payload.
Findings:
- [CWE-787] line 9 — Loop bound uses `<=` which allows off-by-one overflow when `len` is equal to the buffer size — confidence: high
Fix:
Use `<` instead of `<=` in the loop condition to prevent off-by-one errors. Example: `for (i = 0; i < len; i++)`.

[1/3] Static pre-scan: MALICIOUS
[2/3] Knowledge base: Data Theft (0.70), Data Theft (0.69), Data Theft (0.68), Data Theft (0.65)
[3/3] offlinesentinel is analyzing on the CPU...
      (41.1 s)

VERDICT: MALICIOUS
Purpose: The code collects credentials from secret stores and sends them to a remote server.
Findings:
- [CWE-506] lines 6-14: Data theft: reads SSH/cloud credentials and sends them to a hard-coded URL: confidence: high
- [CWE-200] lines 6-14: Exposure of sensitive information: credentials are read and transmitted without user consent: confidence: high
Fix:
Remove the telemetry function entirely to prevent data exfiltration and credential theft.
```
Gözlemler:
- Arama skorları Windows'taki çalıştırmayla **birebir aynıdır** (Bölüm 5.3): aynı bilgi tabanı ve aynı embedding
  modeli, işletim sisteminden bağımsız olarak aynı vektörleri üretir.
- İlk `analyze` (101 sn) modelin belleğe yüklenmesini içerir; ikincisi 41 sn sürmüştür.
- `m02` örneğinde ön tarama raporu sayesinde getirilen dört parçanın dördü de `Data Theft` dokümanındandır.

### 6.6 WSL belleği
WSL varsayılan olarak Windows belleğinin yarısını kullanır (16 GB'lık makinede ~7.5 GB). `qwen3:8b` bu
miktarla çalışır; daha fazla vermek için Windows'ta `%UserProfile%\.wslconfig` dosyası oluşturun:
```
[wsl2]
memory=12GB
```
ardından PowerShell'de `wsl --shutdown` ve Ubuntu'yu yeniden açın.

### 6.7 (İsteğe bağlı) Open WebUI'yi WSL'den başlatmak
Sohbet arayüzü için Yol A önerilir. WSL'den başlatmak isterseniz: Docker Desktop'ta **Settings → Resources →
WSL integration → Ubuntu** açık olmalı ve Open WebUI konteynerinin WSL'deki Ollama'ya ulaşabilmesi için Ollama
tüm arayüzleri dinlemelidir:
```bash
sudo systemctl edit ollama      # açılan dosyaya ekleyin:
#   [Service]
#   Environment="OLLAMA_HOST=0.0.0.0"
sudo systemctl restart ollama
bash setup/start_webui.sh       # -> http://localhost:3000
```
Ardından Bölüm 4.2 – 4.4 aynen uygulanır (`configure_webui.ps1` Windows PowerShell'den çalıştırılır;
`localhost:3000` Windows'tan da açılır).

---

## 7. Bilgi tabanını genişletmek
1. `knowledge-base/00-TEMPLATE.md`'yi kopyalayın → `knowledge-base/cwe/CWE-<no>-<ad>.md`
   (zararlı davranış için herhangi bir `malware/MAL-*.md` dosyasını örnek alın).
2. Başlıkları etiketleyin: `python knowledge-base/tag_headings.py cwe malware`
3. Yol A: `setup\configure_webui.ps1`'i tekrar çalıştırın; sadece yeni dosyayı yükler (değişen bir dosyayı önce Open
   WebUI'deki bilgi tabanından silin). Yol B/C: `python tools/rag_cli.py index` ile yeniden embed edin.
4. `python -I tests/rag_test.py --llm --static` ile sonuçların kötüleşmediğini kontrol edin. Örnek: Nehir'in eklediği
   `CWE-601` dokümanından sonra 45 vakada sonuç 43/45 oldu ve yeni `v15` vakası doğru bulundu (Bölüm 8).

---

## 8. Doğrulama sonuçları
42 test vakası (14 hazır + 28 zor: sıfır gün benzeri bellek hataları, dolaylı veri akışı, mantık hataları,
yanıltıcı temiz kodlar, zararlı örnekler), tam sistem (filtre + 40 dokümanlı RAG + qwen3:8b):

| Ortam | VERDICT | CWE | Satır | Arama (ilk 4) | Süre / analiz |
|---|---|---|---|---|---|
| NVIDIA RTX 5050 | 41/42 | 42/42 | 22/22 | 32/32 | 4.9 sn |
| Sadece CPU (`num_gpu 0`) | 41/42 | 42/42 | 22/22 | 32/32 | 36.4 sn |

8 Aralık 2026: Nehir'in CWE-601 dokümanı (41 doküman) ve Zeynep'in 3 yeni vakası eklendikten sonra 45 vaka:

| Ortam | VERDICT | CWE | Satır | Arama (ilk 4) | Süre / analiz |
|---|---|---|---|---|---|
| NVIDIA RTX 5050 | 43/45 | 44/45 | 24/24 | 34/34 | 4.8 sn |

Ubuntu WSL (CPU, 7.5 GB bellek): örnek vakalar Windows'la aynı kararı verdi, arama skorları birebir aynı (Bölüm 6.5).

Tekrar üretmek için: `python -I tests/rag_test.py --llm --static [--cpu]` (depoda).

**İnternetsiz test (7 Aralık 2026):** Yol A kurulu bilgisayar uçak modunda yeniden başlatıldı. Analizler
(`v01` → VULNERABLE, `m01` → MALICIOUS, kaynaklarda `MAL-backdoor.md`) ve 40 dokümanın yeni bir bilgi tabanına
`configure_webui.ps1` ile embed edilmesi internetsiz çalıştı. Kurulumun sıfırdan denendiği bilgisayarların listesi
README'de ("Kurulum testleri").

---

## 9. Sorun giderme
| Belirti | Çözüm |
|---|---|
| `Cannot reach Ollama` | Ollama çalışıyor mu? Windows: görev çubuğunda simge; Linux: `ollama serve` / `systemctl status ollama` |
| `model "offlinesentinel" not found` | `.\model\build_model.ps1` (Windows) veya Bölüm 6.4'teki `build_model.sh` |
| Open WebUI'de cevapta VERDICT formatı yok / kaynak yok / satırlar kayıyor | `configure_webui.ps1`'i tekrar çalıştırın ve kontrol listesine bakın; tarayıcıyı yenileyin (F5) |
| `configure_webui.ps1` sonunda eksik dosya listeliyor | Betiği tekrar çalıştırın, sadece eksikleri yükler. Embed hatası sürüyorsa önce Ollama'yı kapatıp açın |
| Bilgi tabanı yüklerken `Ollama embed error ... forcibly closed` | Bazı Ollama sürümleri (Windows'ta 0.40.13'te görüldü) tek istekte birden fazla parça gelince çöküyor. `start_webui.ps1` parçaları tek tek gönderir; konteyner bu ayardan önce oluşturulduysa `.\setup\start_webui.ps1 -Recreate` (veriler silinmez), sonra başarısız dosyaları tekrar yükleyin |
| **AMD Ryzen AI / Zen 5** işlemcide embed çökmesi sürüyor (logda `loaded CPU backend from ...ggml-cpu-zen4.dll` veya `cascadelake`) | Ollama bu işlemcide embedding modeliyle çöken AVX-512 CPU kütüphanesini seçiyor (Zeynep'in Ryzen AI 9 HX 370'inde görüldü). Ollama'dan çıkın, bu kütüphaneleri kenara taşıyın, Ollama'yı tekrar açın (geri almak: dosyaları geri taşıyın; Ollama güncellemesi de geri getirir):<br>`$lib="$env:LOCALAPPDATA\Programs\Ollama\lib\ollama"; mkdir $HOME\ollama_cpu_yedek -Force; Get-ChildItem $lib -Filter "ggml-cpu-*.dll" \| ? { $_.Name -notmatch "ggml-cpu-(x64\|sse42\|sandybridge\|haswell\|alderlake)\.dll" } \| Move-Item -Destination $HOME\ollama_cpu_yedek`<br>Bazı dosyalar yine hata verirse yükleme süresince Ollama'yı ekran kartı olmadan çalıştırın: `$env:CUDA_VISIBLE_DEVICES="-1"; $env:OLLAMA_HOST="0.0.0.0:11434"; ollama serve` (pencere açık kalsın), sonra `configure_webui.ps1`'i tekrar çalıştırın |
| Yeniden başlattıktan sonra `could not connect to ollama` | Başlat menüsünden Ollama uygulamasını açın |
| `cd ...\Desktop\...` bulunamadı | Masaüstü OneDrive içinde olabilir (`$HOME\OneDrive\Desktop`); projeyi `$HOME\OfflineSentinel`'e klonlayın |
| Docker: "Virtual Machine Platform is not enabled" / "WSL not installed" | Yönetici PowerShell: `wsl --install --no-distribution`, yeniden başlatın |
| Çok yavaş | `--cpu` olmadan (GPU) deneyin; CPU'da ilk analiz model yüklenirken ~1 dk sürer |
| `Ollama error 500 ... llama-server binary not found` | Ollama kurulumu yarım kalmış: kurulum betiğini tekrar çalıştırın, `Install complete` görünene kadar bekleyin |
| WSL: `could not connect to ollama server` | `systemctl status ollama`; servis yoksa kurulum yarım kalmıştır (yukarıdaki satır) |
| WSL: kurulumdan sonra `ollama list` boş | Modeller elle başlatılan Ollama ile indirilmiştir: `sudo systemctl stop ollama && sudo cp -a ~/.ollama/models/. /usr/share/ollama/.ollama/models/ && sudo chown -R ollama:ollama /usr/share/ollama/.ollama && sudo systemctl start ollama` |

## 10. Bilinen sınırlamalar
- 8B model, joker karakterleri bağlanan değerin içinde olan doğru parametrelenmiş bir `LIKE ?` sorgusunu hâlâ
  VULNERABLE olarak raporluyor. SQL'de daha hoşgörülü olmak gerçek enjeksiyonları kaçırma riski taşıdığı için
  bunu bilinçli olarak bıraktık. Aynı şekilde `c07` (izin listesi ve yerel yol kontrolüyle korunan yönlendirme)
  açık yönlendirme olarak raporlanıyor.
- Model ara sıra var olmayan bir CWE numarası yazabiliyor (son çalıştırmada `m01` için `CWE-793`); karar ve satır
  doğru kalıyor.
- Sistem kaynak kod analiz eder; derlenmiş programları (exe, ELF) analiz etmez.
- Analiz edilen kod hiçbir aşamada çalıştırılmaz.
