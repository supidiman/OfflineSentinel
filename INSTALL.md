# OfflineSentinel — Installation Guide

OfflineSentinel is a fully **offline** analyzer that reads the given code **without running it** and looks
for security vulnerabilities and malicious behavior. Every analysis returns one of three verdicts:

| VERDICT | Meaning |
|---|---|
| **CLEAN** | No unvalidated external input reaches a dangerous operation. |
| **VULNERABLE** | The code does a legitimate job but contains an exploitable mistake (e.g. SQL injection). |
| **MALICIOUS** | The code itself was written to cause harm (reverse shell, obfuscated payload, backdoor...). |

Each finding includes a CWE number, a line number, a confidence level and a suggested fix.

**Components:** Ollama (`qwen3:8b` language model + `qwen3-embedding:0.6b` embedding model),
Open WebUI (the interface, in Docker), the knowledge base (`knowledge-base/cwe/` vulnerability classes and
`knowledge-base/malware/` malicious behaviors) and the static pre-scan filter (`filter/`), which numbers the
code lines and gives the model a rule-based analysis report before it answers.

---

## 0. Requirements

| | Minimum | Recommended |
|---|---|---|
| Operating system | Windows 10/11 (64-bit) | |
| RAM | 12 GB | 16 GB or more |
| Free disk space | 20 GB | |
| GPU | Not required | An NVIDIA/AMD GPU makes analysis much faster |

Programs to install:
- **Ollama** — https://ollama.com/download
- **Docker Desktop** — https://www.docker.com/products/docker-desktop

> **Internet is only needed during installation** (to download the models and Open WebUI).
> After installation the internet can be disconnected; analysis runs entirely locally.
> If the computer can never connect to the internet, see [Appendix A](#appendix-a-fully-offline-installation).

---

## Before you start (Windows notes)

- **Docker Desktop needs WSL.** If Docker says *"WSL not installed"* or *"Virtual Machine Platform"*, open
  PowerShell **as administrator**, run `wsl --install --no-distribution` and **restart** the computer.
- **After a restart, open the Ollama app** (Start menu → Ollama) and **Docker Desktop**, and wait until
  Docker shows *Engine running*.
- **Desktop inside OneDrive:** if `cd $HOME\Desktop\OfflineSentinel` fails, the desktop is at
  `$HOME\OneDrive\Desktop` (or `Masaüstü`). Easiest: clone the project into `$HOME\OfflineSentinel`.
- **Python is not needed** to use the system. It is only needed for the automatic tests (`tests/`) and
  `tools/rag_cli.py`: `winget install Python.Python.3.12`.

## 1. Install (one command)

In the project folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\install.ps1
```

It checks Ollama and Docker, downloads `qwen3:8b` and `qwen3-embedding:0.6b` (~5.8 GB), builds the
`offlinesentinel` model and starts Open WebUI with all RAG settings (offline mode, embedding model,
chunk 1000/150, Top K 4, RAG template, side LLM calls off). It ends with `Ready: http://localhost:3000`.

> On a computer without a GPU nothing changes; Ollama uses the CPU automatically.
> `install.ps1 -Cpu` forces CPU-only (e.g. if the GPU driver crashes, see Troubleshooting).

## 2. Create the account (in the browser, 1 minute)

Open **http://localhost:3000** and sign up. **The first account becomes the admin.** It is stored only
on this computer. (Forgot the password: `.\setup\reset_password.ps1`)

## 3. Automatic configuration (one command)

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\configure_webui.ps1
```

It asks for the e-mail and password of the account from step 2 (sent only to `localhost:3000`) and:

- adds the **OfflineSentinel Static Pre-Scan** filter and switches it on,
- creates the knowledge base **`OfflineSentinel-KB`** and uploads the 41 documents of `knowledge-base\cwe\` and
  `knowledge-base\malware\` one by one. Open WebUI splits each one into chunks and embeds them with
  `qwen3-embedding:0.6b` on this computer (about 1-3 minutes on a CPU). Documents already there are skipped,
  a failed upload is retried, and missing ones are listed at the end,
- creates the **OfflineSentinel** model: base `offlinesentinel:latest`, system prompt, knowledge base,
  filter, **Function Calling = Legacy**, **think = Off**, unneeded capabilities off,
- turns **Rich Text Input for Chat** off for your account (pasted code keeps its blank lines),
- prints a check list of every setting.

Running it again is safe (it updates, it does not duplicate). Refresh the browser (F5) afterwards.

> To upload the knowledge base by hand instead (Workspace → Knowledge), see Appendix B5; then run the
> script with `-NoUpload` and it only checks the 41 files.

> **Open WebUI was already installed on this computer?** `install.ps1` reuses an existing container named
> `open-webui`. To apply the OfflineSentinel RAG settings to it run `.\setup\start_webui.ps1 -Recreate`
> (accounts, chats and knowledge bases are kept in the volume).

## 4. Usage

> If pasted code loses its blank lines: **Settings → Interface → Rich Text Input for Chat → off**
> (step 3 does this for you).

1. **New Chat** → select **OfflineSentinel** in the model selector at the top.
2. **Paste** the code into the message (inside ``` ``` is best). Pasting is more reliable than attaching a file:
   an attached file is split into chunks and the model may see only parts of it. For example:

   ````
   Analyze this python code:
   ```
   import os
   from flask import request
   host = request.args.get("h")
   os.system("nslookup " + host)
   ```
   ````

3. Example output:

   ```
   VERDICT: VULNERABLE
   Purpose: Runs a DNS lookup for a domain name supplied by the user.
   Findings:
   - [CWE-78] line 4 — host is appended to a shell command without validation — confidence: high
   Fix:
   Use subprocess.run(["nslookup", host], shell=False) and validate host.
   ```

The **Sources** link under the answer shows which knowledge base documents the model consulted. The line
numbers refer to the numbered code that the filter shows the model (`  4| os.system(...)`).

**Expected time (one analysis):**

| | Time |
|---|---|
| With a GPU (measured: RTX 5050) | ~5 s |
| CPU only (measured: Intel Core Ultra 9 185H, `--cpu` test run) | ~36 s |
| CPU only, Ubuntu WSL with 7.5 GB memory (measured) | ~40-100 s |
| First analysis (while the model loads into memory) | ~1 min |

Older or lower-core processors take longer. After the first analysis the model stays in memory for
5 minutes; analyses during that time are fast.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `localhost:3000` does not open | Is Docker Desktop running (*Engine running*)? Then run `start_webui.ps1` again. Logs: `docker logs open-webui` |
| Docker: *WSL not installed* / *Virtual Machine Platform* | Admin PowerShell: `wsl --install --no-distribution`, restart the computer. |
| `could not connect to ollama` after a restart | Open the Ollama app from the Start menu. |
| Knowledge upload: `Ollama embed error ... forcibly closed` | Some Ollama versions crash when several chunks are embedded in one request. `start_webui.ps1` sends one chunk at a time; if the container was created before this setting, run `.\setup\start_webui.ps1 -Recreate` (data is kept) and upload the failed files again. |
| Embedding still crashes on an **AMD Ryzen AI / Zen 5** CPU (log: `loaded CPU backend from ...ggml-cpu-zen4.dll` or `cascadelake`) | Ollama picks an AVX-512 CPU library that crashes with the embedding model on this CPU. Quit Ollama, move those libraries aside, open Ollama again (undo: move them back; an Ollama update also restores them):<br>`$lib="$env:LOCALAPPDATA\Programs\Ollama\lib\ollama"; mkdir $HOME\ollama_cpu_yedek -Force; Get-ChildItem $lib -Filter "ggml-cpu-*.dll" \| ? { $_.Name -notmatch "ggml-cpu-(x64\|sse42\|sandybridge\|haswell\|alderlake)\.dll" } \| Move-Item -Destination $HOME\ollama_cpu_yedek`<br>If some uploads still fail, run Ollama without the GPU while uploading: `$env:CUDA_VISIBLE_DEVICES="-1"; $env:OLLAMA_HOST="0.0.0.0:11434"; ollama serve` (keep that window open) and run `configure_webui.ps1` again. |
| `configure_webui.ps1`: files still missing at the end | Run it again: it uploads only the missing ones. If embedding keeps failing, quit and reopen Ollama first. |
| `configure_webui.ps1` fails | Do the steps in Appendix B by hand. |
| `offlinesentinel` is not in the model list | Is Ollama running (`ollama list`)? Run `.\model\build_model.ps1`. |
| No sources in the answer, odd CWE numbers | Run `configure_webui.ps1` again and look at its check list (Function Calling = legacy, knowledge base). |
| The answer takes very long / shows "Thinking..." | Run `configure_webui.ps1` again (think = Off). |
| Knowledge base files are not processed | Is `qwen3-embedding:0.6b` in the output of `ollama list`? |
| Line numbers in the answer are wrong / no "static pre-scan" effect | Run `configure_webui.ps1` again; its check list shows the filter. |
| Settings need to be reset | `start_webui.ps1 -Recreate` — recreates the container; account, knowledge base and model are kept. |

---

## Appendix A: Fully offline installation

On **another computer with internet access**, run `install.ps1`, then copy these over:

```powershell
# Save the Open WebUI image to a file (~4 GB)
docker save ghcr.io/open-webui/open-webui:main -o open-webui.tar
```

The Ollama models are in `%USERPROFILE%\.ollama\models`; copy the whole folder.

On the target computer:

```powershell
docker load -i open-webui.tar
```

and paste the models folder into the same location. Then run `install.ps1` (nothing is downloaded again).

---

## Appendix B: Manual configuration (only if `configure_webui.ps1` fails)

The individual commands that `install.ps1` runs, and the clicks that `configure_webui.ps1` replaces:

### B1. Download the models

Open PowerShell and run (about 6 GB in total):

```powershell
ollama pull qwen3:8b
ollama pull qwen3-embedding:0.6b
```

### B2. Create the OfflineSentinel model

Go to the project folder and create the model:

```powershell
cd <project folder>\OfflineSentinel
powershell -ExecutionPolicy Bypass -File .\model\build_model.ps1
```

It should end with `success`. Check: `offlinesentinel:latest` should appear in the output of `ollama list`.

> On a computer without a GPU you do not need to do anything; Ollama uses the CPU automatically.

### B3. Start Open WebUI

Make sure Docker Desktop is running, then:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\start_webui.ps1
```

On the first run Open WebUI is downloaded (~4 GB, a few minutes). When it prints
`Ready: http://localhost:3000`, open **http://localhost:3000** in a browser.

The script applies these settings automatically; there is no need to change them by hand:
offline mode, Ollama connection, embedding model (`qwen3-embedding:0.6b`), chunk size 1000/150,
Top K 4, the OfflineSentinel RAG template, and turning off unnecessary side LLM calls.

### B4. Create the admin account

The sign-up screen appears on the first visit. **The first person to sign up becomes the admin.**
Enter a name, e-mail and password. The account is stored only on this computer and sent nowhere.

> If you forget the password: `powershell -ExecutionPolicy Bypass -File .\setup\reset_password.ps1`

### B5. Upload the knowledge base

1. Left menu → **Workspace** → **Knowledge** → **+ / Create**.
2. Name: `OfflineSentinel-KB` → Create.
3. Drag and drop **all `.md` files** from `knowledge-base\cwe\` (27 files) **and** `knowledge-base\malware\`
   (14 files) onto the page that opens: 41 files in total.
   (Do **not** upload `README.md` and `00-TEMPLATE.md` from the root of `knowledge-base\`.)
4. Wait until every file is processed (a few seconds each).

### B5b. Install the static pre-scan filter

1. Left menu → your name → **Admin Panel** → **Functions** → **+** (New Function).
2. Delete the example text and paste the **whole content** of `filter\offlinesentinel_filter.py`.
3. **Save**. In the Functions list, switch the toggle of **OfflineSentinel Static Pre-Scan** **on**.

The filter runs before the model on every message. It never executes the code; it only reads it.

### B6. Configure the OfflineSentinel model in Open WebUI

1. **Workspace → Models → +** (Create).
2. **Model Name:** `OfflineSentinel`
3. **Base Model:** `offlinesentinel:latest`
4. **System Prompt:** paste the whole content of `model\system_prompt.md` (Open WebUI may send its own
   system message, which would hide the prompt inside the Modelfile).
4b. **Knowledge:** select `OfflineSentinel-KB`.
5. **Filters:** tick **OfflineSentinel Static Pre-Scan**.
6. Open **Advanced Params → Show** and change these two:

   | Setting | Value | Why |
   |---|---|---|
   | **Function Calling** | **Legacy** | In the default mode the model never uses the knowledge base. |
   | **think (Ollama)** | **Off** | When on, an analysis takes much longer. |

   These buttons change value each time you click them. Keep clicking until the correct value is shown.
7. **Save & Create**.

> **Both settings are mandatory.** If they are forgotten, the model does not use the knowledge base and invents CWE numbers.
> **Function Calling must stay Legacy**: the filter does not need tool calling, and in Native mode the knowledge
> base is not injected automatically.

### B7. Rich Text Input

Your name (bottom left) → **Settings → Interface** → turn **Rich Text Input for Chat** **off**.


---

## Project folder

```
OfflineSentinel/
├── README.md                 ← project overview, architecture, team, results
├── INSTALL.md                ← this file
├── HOW_TO_IMPLEMENT.md       ← RAG tutorial (Turkish): Open WebUI, Ollama directly, Ubuntu WSL, with example runs
├── rag.zip                   ← the RAG package (built by tools/make_rag_zip.py)
├── LICENSE                   ← MIT
├── filter/
│   └── offlinesentinel_filter.py ← static pre-scan (Open WebUI Filter, added by step 3); also used by the tests
├── knowledge-base/
│   ├── cwe/                  ← 27 documents: decision guide + 26 vulnerability classes (upload)
│   ├── malware/              ← 14 documents: decision guide + 13 malicious behaviors (upload)
│   ├── tag_headings.py       ← adds the label to headings when a document is added
│   ├── 00-TEMPLATE.md, README.md
├── model/
│   ├── system_prompt.md      ← the model's instructions and VERDICT definitions
│   ├── build_model.ps1 / .sh ← creates the offlinesentinel model (Windows / Linux)
│   └── Modelfile             ← generated by build_model.ps1
├── setup/
│   ├── install.ps1           ← step 1: checks, models, offlinesentinel, Open WebUI
│   ├── configure_webui.ps1   ← step 3: knowledge base + filter + model + settings through the local API
│   ├── start_webui.ps1 / .sh ← starts Open WebUI with all settings (Windows / Linux)
│   ├── rag_template.txt      ← template that passes knowledge base content to the model
│   └── reset_password.ps1
├── tools/
│   ├── rag_cli.py            ← RAG without Open WebUI: index / search / analyze directly with Ollama
│   └── make_rag_zip.py       ← builds rag.zip
└── tests/
    ├── rag_test.py           ← automatic evaluation (14 built-in + 31 cases), directly against Ollama
    ├── cases/                ← 31 harder test cases + cases.json (expected verdict, CWE, lines)
    └── results_*.txt         ← earlier test results
```
