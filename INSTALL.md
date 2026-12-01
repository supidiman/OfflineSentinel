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
| RAM | 16 GB | 32 GB |
| Free disk space | 20 GB | |
| GPU | Not required | An NVIDIA/AMD GPU makes analysis much faster |

Programs to install:
- **Ollama** — https://ollama.com/download
- **Docker Desktop** — https://www.docker.com/products/docker-desktop

> **Internet is only needed during installation** (to download the models and Open WebUI).
> After installation the internet can be disconnected; analysis runs entirely locally.
> If the computer can never connect to the internet, see [Appendix A](#appendix-a-fully-offline-installation).

---

## 1. Download the models

Open PowerShell and run (about 6 GB in total):

```powershell
ollama pull qwen3:8b
ollama pull qwen3-embedding:0.6b
```

## 2. Create the OfflineSentinel model

Go to the project folder and create the model:

```powershell
cd <project folder>\OfflineSentinel
powershell -ExecutionPolicy Bypass -File .\model\build_model.ps1
```

It should end with `success`. Check: `offlinesentinel:latest` should appear in the output of `ollama list`.

> On a computer without a GPU you do not need to do anything; Ollama uses the CPU automatically.

## 3. Start Open WebUI

Make sure Docker Desktop is running, then:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\start_webui.ps1
```

On the first run Open WebUI is downloaded (~4 GB, a few minutes). When it prints
`Ready: http://localhost:3000`, open **http://localhost:3000** in a browser.

The script applies these settings automatically; there is no need to change them by hand:
offline mode, Ollama connection, embedding model (`qwen3-embedding:0.6b`), chunk size 1000/150,
Top K 4, the OfflineSentinel RAG template, and turning off unnecessary side LLM calls.

## 4. Create the admin account

The sign-up screen appears on the first visit. **The first person to sign up becomes the admin.**
Enter a name, e-mail and password. The account is stored only on this computer and sent nowhere.

> If you forget the password: `powershell -ExecutionPolicy Bypass -File .\setup\reset_password.ps1`

## 5. Upload the knowledge base

1. Left menu → **Workspace** → **Knowledge** → **+ / Create**.
2. Name: `OfflineSentinel-KB` → Create.
3. Drag and drop **all `.md` files** from `knowledge-base\cwe\` (26 files) **and** `knowledge-base\malware\`
   (14 files) onto the page that opens: 40 files in total.
   (Do **not** upload `README.md` and `00-TEMPLATE.md` from the root of `knowledge-base\`.)
4. Wait until every file is processed (a few seconds each).

## 5b. Install the static pre-scan filter

1. Left menu → your name → **Admin Panel** → **Functions** → **+** (New Function).
2. Delete the example text and paste the **whole content** of `filter\offlinesentinel_filter.py`.
3. **Save**. In the Functions list, switch the toggle of **OfflineSentinel Static Pre-Scan** **on**.

The filter runs before the model on every message. It never executes the code; it only reads it.

## 6. Configure the OfflineSentinel model in Open WebUI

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

## 7. Usage

> **Once per browser:** your name (bottom left) → **Settings → Interface** → turn **Rich Text Input for Chat**
> **off**. With it on, pasted code loses its blank lines and the line numbers no longer match the file.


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
| With a GPU | ~3-5 s |
| CPU only (8 cores, Ryzen 7 7840HS) | ~15-25 s |
| First analysis (while the model loads into memory) | ~1 min |

Older or lower-core processors take longer. After the first analysis the model stays in memory for
5 minutes; analyses during that time are fast.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `localhost:3000` does not open | Is Docker Desktop running? Then run `start_webui.ps1` again. Logs: `docker logs open-webui` |
| `offlinesentinel` is not in the model list | Is Ollama running (`ollama list`)? Repeat step 2. |
| No sources in the answer, odd CWE numbers | Check **Function Calling = Legacy** and **Knowledge = OfflineSentinel-KB** from step 6. |
| The answer takes very long / shows "Thinking..." | Check **think = Off** from step 6. |
| Knowledge base files are not processed | Is `qwen3-embedding:0.6b` in the output of `ollama list`? |
| Line numbers in the answer are wrong / no "static pre-scan" effect | Step 5b: is the filter toggle on, and is it ticked under **Filters** in the model (step 6)? |
| Settings need to be reset | `start_webui.ps1 -Recreate` — recreates the container; account, knowledge base and model are kept. |

---

## Appendix A: Fully offline installation

On **another computer with internet access**, do steps 1 and 3, then copy these over:

```powershell
# Save the Open WebUI image to a file (~4 GB)
docker save ghcr.io/open-webui/open-webui:main -o open-webui.tar
```

The Ollama models are in `%USERPROFILE%\.ollama\models`; copy the whole folder.

On the target computer:

```powershell
docker load -i open-webui.tar
```

and paste the models folder into the same location. Then continue from step 2.

---

## Project folder

```
OfflineSentinel/
├── README.md                 ← project overview, architecture, team, results
├── INSTALL.md                ← this file
├── filter/
│   └── offlinesentinel_filter.py ← static pre-scan (Open WebUI Filter, step 5b); also used by the tests
├── knowledge-base/
│   ├── cwe/                  ← 26 vulnerability documents (upload)
│   ├── malware/              ← 14 malicious-behavior documents (upload)
│   ├── tag_headings.py       ← adds the label to headings when a document is added
│   ├── 00-TEMPLATE.md, README.md
├── model/
│   ├── system_prompt.md      ← the model's instructions and VERDICT definitions
│   ├── build_model.ps1       ← creates the offlinesentinel model
│   └── Modelfile             ← generated by build_model.ps1
├── setup/
│   ├── start_webui.ps1       ← starts Open WebUI with all settings
│   ├── rag_template.txt      ← template that passes knowledge base content to the model
│   └── reset_password.ps1
└── tests/
    ├── rag_test.py           ← automatic evaluation (14 built-in + 28 cases), directly against Ollama
    ├── cases/                ← 28 harder test cases + cases.json (expected verdict, CWE, lines)
    └── results_*.txt         ← earlier test results
```
