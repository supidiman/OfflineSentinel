# OfflineSentinel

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
 │ numbers the lines · 70+ CWE rules (C, Python, JS, PHP, Java, shell, PowerShell)         │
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
