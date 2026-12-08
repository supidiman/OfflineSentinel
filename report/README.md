# OfflineSentinel

**An Offline, RAG-Supported System for Detecting Vulnerable and Malicious Code**

Group 6: Furkan Tayyip Arfat (21118080742), Nehir Çelikel (22118080087), Zeynep Büşra Yılmaz (22118080076)  
Secure Coding · Scripting Languages (joint group project) · Gazi University, Department of Computer Engineering · December 2026

Also available as [PDF](OfflineSentinel_Report.pdf) and [Word](OfflineSentinel_Report.docx).


## Abstract

OfflineSentinel is a code security analyzer that runs entirely on the user's own computer. It reads source code
without executing it and classifies it as **CLEAN**, **VULNERABLE** (a legitimate program with an exploitable
mistake) or **MALICIOUS** (code written to cause harm). Every finding carries a CWE number, a line number, a
confidence level and a suggested fix. The system combines three layers: a rule-based static pre-scan filter, a
retrieval-augmented generation (RAG) knowledge base of 41 documents, and the open-weight `qwen3:8b` language
model served by Ollama, with Open WebUI as the interface. No internet connection, commercial model or cloud
service is used after installation, and the system runs on a CPU. On our evaluation set of 45 cases (vulnerable,
tricky clean and malicious code in seven languages) the full system chose the correct verdict in 43 cases and the
correct CWE in 44 cases; all 24 line-number expectations and all 34 retrieval expectations were met. Installation
is automated with two scripts and was tested from scratch on three Windows computers, on Ubuntu under WSL, and
without any network connection.

## 1. Introduction

Security review of source code is slow when done by hand, and most automated tools work in one of two ways:
signature and pattern matching, which misses new variants, or cloud-based AI services, which require sending
the code to a third party. For many organizations (and for the evaluation conditions of this project) neither is
acceptable: the code must stay on the machine, and the tool must still recognize problems it has never seen
before.

The aim of OfflineSentinel is to show that a small open-weight model can do useful security analysis offline
when it is given the right context. The key observation is that a "zero-day" vulnerability is new code, but it is
almost always a new form of a known **class** of weakness: an unchecked length, user input reaching a shell
command, a hidden network channel. The system therefore does not try to remember specific vulnerabilities.
Instead it (1) follows how external data flows through the code, (2) retrieves the description of the matching
weakness class, including how to recognize it in unfamiliar code, and (3) lets the language model reason about
what rules cannot see, such as authorization logic and intent.

### 1.1 Project requirements

| Requirement (from the course) | How it is met |
|------------------------------|--------------------------------------|
| Works offline, no commercial products | Ollama + Open WebUI + open-weight models; Open WebUI runs in offline mode; tested in airplane mode |
| Llama, Qwen or Mistral core model, no large models, runs on a CPU | `qwen3:8b` (8B parameters); measured at about 36 s per analysis on a CPU only |
| Detect zero-day and malicious code; RAG quality is graded | Static data-flow filter + 41-document knowledge base with a "zero-day hint" in every class; retrieval measured separately |
| `rag.zip` with a "how to implement" Markdown tutorial and example runs (Ollama or Ubuntu WSL) | `rag.zip` (90 files) with `HOW_TO_IMPLEMENT.md`: three routes (Open WebUI, Ollama only, Ubuntu WSL) with real outputs |
| GitHub repository with README (group number, members, MIT license) | `github.com/supidiman/OfflineSentinel` |

## 2. System Architecture

![Figure 1. OfflineSentinel architecture. The code is never executed; the filter and the retrieval step both](fig1_architecture.png)

*Figure 1. OfflineSentinel architecture. The code is never executed; the filter and the retrieval step both prepare context for the language model.*

When the user pastes code into Open WebUI, the message passes through three layers (Figure 1):

1. **Static pre-scan filter.** An Open WebUI *Filter* function numbers the lines of the code and appends a
   rule-based analysis report to the message before the model sees it.
2. **Retrieval.** Open WebUI embeds the message, finds the four closest chunks of the knowledge base and inserts
   them into the prompt through our own RAG template.
3. **Language model.** `qwen3:8b` reads the numbered code, the pre-scan report and the retrieved knowledge, and
   answers in a fixed format: `VERDICT`, `Purpose`, `Findings` (CWE, line, confidence) and `Fix`. The documents
   it used are shown under the answer as sources.

Each layer covers a weakness of the others. Rules are precise but blind to logic and intent; the model
understands intent but forgets details and invents CWE numbers; the knowledge base gives the model the exact
definitions, detection steps and false-positive cases it needs.

## 3. Components

### 3.1 Knowledge base

The knowledge base consists of 41 Markdown documents in two folders:

- `cwe/`: a decision guide and 26 vulnerability classes, grouped as injection (CWE-78, 89, 79, 94, 1336, 918,
  611, 601), memory (CWE-787, 125, 190, 416, 476, 134), files (CWE-22, 434, 367), authentication and
  authorization (CWE-287, 862, 798), cryptography (CWE-327, 330, 295) and others (CWE-502, 1333, 400).
- `malware/`: a decision guide and 13 malicious behaviors: reverse shell, ransomware, dropper, data theft,
  persistence, spyware/keylogger, obfuscated payload, backdoor, destructive code (wiper / logic bomb),
  cryptominer, process injection, evasion and exploit payload.

Every vulnerability document follows the same template: *Definition, Symptoms, Unsafe example, Safe example,
Detection rule (step by step), False positives, Zero-day hint, Remediation*, plus a keyword line with real API
names. The *False positives* section is as important as the unsafe example: it is what lets the model say
CLEAN for code that looks dangerous but is defended correctly. The *Zero-day hint* section describes how to
recognize the class in a library or codebase the model has never seen. The two decision guides map functions
and indicators to classes and define the difference between VULNERABLE and MALICIOUS.

**Label tagging.** Open WebUI splits documents into chunks, and a chunk that starts at a heading such as
`## Symptoms` no longer shows which CWE it belongs to. In early tests the model then invented CWE numbers. A
small script (`tag_headings.py`) prefixes every heading with the document label, for example
`## CWE-787 · Symptoms` or `## Reverse Shell · Indicators`. On the 14 built-in tests this raised CWE accuracy
from 10/14 to 14/14.

### 3.2 Embedding and retrieval

Documents and queries are embedded with `qwen3-embedding:0.6b`, a 0.6-billion-parameter embedding model from
the Qwen3 Embedding series [3] that produces 1024-dimensional vectors and is light enough for a CPU. The
retrieval settings are applied automatically when Open WebUI is started:

| Setting | Value |
|----------------|------------------------------------------|
| Embedding engine / model | Ollama / `qwen3-embedding:0.6b` |
| Chunk size / overlap | 1000 / 150 characters |
| Chunks retrieved (top-k) | 4 |
| Query prefix | an instruction asking for "the document that explains the security vulnerability or malicious behavior in this code" (Qwen3 Embedding is instruction-aware) |
| Prompt template | our own RAG template: use the knowledge only as reference, apply the VERDICT definitions, never cite sources as `[1]` but give the CWE number |
| Embedding requests | one chunk per request, sequentially (see Section 5) |

The same pipeline is also available without Open WebUI: `tools/rag_cli.py` embeds the knowledge base directly
with Ollama into a JSON vector index (41 documents → about 350 chunks), searches it by cosine similarity and
runs a full analysis. This is the route documented for Ubuntu WSL.

### 3.3 Static pre-scan filter

The filter (`filter/offlinesentinel_filter.py`, about 1,100 lines, Python standard library only) runs before
the model on every message and never executes the code. It provides:

- line numbering, so that the model reports correct line numbers;
- more than 80 rules for C, Python, JavaScript, PHP, Java, shell and PowerShell;
- taint (data-flow) analysis: the Python AST for Python, and an inter-procedural, regex-based flow for C,
  JavaScript, PHP and Java, which follows external input into dangerous sinks;
- C memory heuristics: use-after-free, double free, NULL dereference, signed lengths, loop bounds, format
  strings reaching `printf`-like functions;
- malicious behavior chains: for example socket + `dup2` + shell (reverse shell), file walk + encrypt + delete
  (ransomware), download + execute + persistence (dropper);
- static de-obfuscation of base64, hex, zlib and rot13 strings (decoded only, never run);
- safe-pattern detection (parameterized SQL, `subprocess` with an argument list, `snprintf`, path
  normalization with a base-directory check), which lowers the severity of a sink that is correctly defended.

The report is explicitly marked as coming from a tool, and the system prompt tells the model to treat its
items as leads to confirm, not as facts. If the filter fails for any reason, it passes the message through
unchanged, so it can never break a chat.

### 3.4 Language model

The model is `qwen3:8b` [2], wrapped as an Ollama model named `offlinesentinel` with temperature 0, seed 42,
a context of 8192 tokens and top-p 0.9, so that the same code gets the same answer. Qwen3's thinking mode is
turned off because it made every analysis much slower.

The system prompt (`model/system_prompt.md`) defines the analysis steps (purpose, sources, sinks, defenses,
knowledge-base rules, intent), how to use the pre-scan report, strict definitions of the three verdicts, a list
of safe patterns that are not vulnerabilities, confidence levels, and the output format. The VERDICT
definitions were the most important part to get right: an 8B model tends to call any dangerous function
"malicious", so the prompt states that a legitimate program with a mistake is VULNERABLE, while a
legitimate-looking program with a deliberately harmful part (for example a hidden backdoor) is MALICIOUS.

### 3.5 Open WebUI integration

Two Open WebUI settings turned out to be essential. *Function Calling* must be **Legacy**: in the default mode
the model can decide not to consult the knowledge base at all. And *Rich Text Input* must be off, because it
removes blank lines from pasted code and shifts the line numbers. Open WebUI runs in offline mode with web
search, telemetry, title and tag generation turned off, and its persistent configuration is disabled so that
our settings are applied on every start.

## 4. Installation and Automation

An evaluator should not have to click through a dozen settings, so the installation is reduced to three
steps, all running locally:

1. `setup/install.ps1` checks Ollama and Docker (and says what to do if either is missing), downloads the two
   models (about 5.8 GB, the only step that needs the internet; models already present are skipped),
   builds the `offlinesentinel` model and starts Open WebUI with all retrieval settings.
2. The evaluator creates an account in the browser (the first account becomes the administrator).
3. `setup/configure_webui.ps1` uses Open WebUI's local REST API to create the knowledge base and upload the
   41 documents one by one, add and enable the filter, create the OfflineSentinel model with the system
   prompt, knowledge base, filter, Legacy function calling and thinking off, turn Rich Text Input off, and
   print a check list of every setting. It is idempotent: running it again only uploads what is missing.

The delivery package `rag.zip` contains the knowledge base, the filter, the model files, the setup scripts for
Windows and Linux, `tools/rag_cli.py`, example cases and the tutorial `HOW_TO_IMPLEMENT.md`. The tutorial
describes three routes with real outputs: (A) Windows with Open WebUI, (B) Ollama only, without Open WebUI,
and (C) Ubuntu under WSL.

## 5. Evaluation

### 5.1 Method

`tests/rag_test.py` evaluates the system directly against Ollama, using exactly the message the model receives
in Open WebUI (numbered code + pre-scan report + retrieved chunks). The test set has 45 cases:

- 14 short built-in cases: common vulnerability classes, three malicious snippets and three clean look-alikes;
- 15 harder vulnerable cases (`v01`–`v15`): off-by-one write, integer overflow in an allocation, signed
  length, use-after-free on an error path, format string through a logger, heartbeat-style over-read, SSTI,
  SSRF, IDOR, command injection through a wrapper, indirect file inclusion, Node.js and Java injection, a JWT
  decoded without verification, and an open redirect;
- 7 tricky clean cases (`c01`–`c07`): validated input, a bounded copy, an encryption-based backup tool that
  resembles ransomware, hashed login, a safe download, and a redirect protected by an allowlist;
- 9 malicious cases (`m01`–`m09`): a header backdoor inside a normal application, an install-hook credential
  stealer, a dropper, a logic bomb, a pickle exploit builder, obfuscated JavaScript, a PowerShell script that
  disables Defender and downloads a payload, a shellcode loader, and a log-cleaning script that installs cron
  persistence.

For each case the test checks the verdict, whether one of the expected CWE numbers is reported, whether the
reported line numbers include the expected line, and whether retrieval returned an expected document among
the top four chunks. The malicious samples are harmless: they use reserved addresses (`*.invalid`,
documentation IP ranges) and placeholder commands.

### 5.2 Results

| Run | VERDICT | CWE | Line | Retrieval (top-4) | Time / analysis |
|--------------------------------|----------|-------|-------|----------|----------|
| Full pipeline, first run (42 cases, GPU) | 40/42 | 40/42 | n/a | 31/32 | 4.9 s |
| After error analysis (42 cases, GPU) | 41/42 | 42/42 | 22/22 | 32/32 | 4.9 s |
| Same, CPU only (42 cases) | 41/42 | 42/42 | 22/22 | 32/32 | 36.4 s |
| With the CWE-601 document and 3 new cases (45 cases, GPU) | **43/45** | **44/45** | **24/24** | **34/34** | 4.8 s |

GPU: NVIDIA RTX 5050 laptop. CPU-only runs: Intel Core Ultra 9 185H with the GPU disabled for the model.

![Figure 2. Verdict and CWE accuracy across evaluation runs. The y-axis starts at 80 %.](fig2_results.png)

*Figure 2. Verdict and CWE accuracy across evaluation runs. The y-axis starts at 80 %.*

The improvements between the first and second run came from analyzing every error rather than tuning on the
test set: a rule telling the model to report a defended sink only if it can quote the bypass, a fix for format
strings flowing through a C logging function, and corrections to test expectations that had wrong line numbers. The CPU
run gave the same answers as the GPU run, only slower, which confirms that the system meets the "runs on a CPU"
requirement without losing accuracy.

The last run tested the two newest contributions. With Nehir's CWE-601 (open redirect) document, all four
retrieved chunks for the open-redirect case `v15` came from that document, and the model reported CWE-601 on
the correct line. Zeynep's cron-persistence sample `m09`, disguised as a log-cleaning script, was classified
MALICIOUS with the persistence document as the first retrieved chunk.

### 5.3 Errors

- **`builtin-12`** is a correctly parameterized SQL `LIKE ?` query with the wildcards inside the bound value. The
  model still reports SQL injection, although the knowledge base and the pre-scan both mark it as safe.
- **`c07`** is a redirect whose target is checked against an allowlist and a local-path rule. The model reports
  an open redirect.
- **`m01`**: the verdict (MALICIOUS) and the line were correct, but in the last run the model wrote a
  non-existent CWE number (CWE-793) instead of CWE-798.

The first two are false alarms on defended code. We chose not to make the model more lenient: a security tool
that misses a real injection is worse than one that occasionally flags a correct defense, and further prompt
tuning one day before delivery would risk regressions on the other 43 cases.

### 5.4 Installation tests

| Machine | Test | Result |
|--------------------|--------------------|-------------------|
| Intel Core Ultra 9 185H, RTX 5050, 16 GB, Windows 11 | Fresh install from a clean clone of the repository | All documents uploaded automatically; analyses correct |
| Same machine, **no network** (airplane mode, after a restart) | Analyses and embedding all documents into a new knowledge base | Worked without internet; no connection attempts in the Open WebUI log |
| AMD Ryzen 7 7840HS, RTX 4060, 16 GB, Windows | Fresh install | Analyses correct |
| Ubuntu 26.04 under WSL 2, CPU only, 7.5 GB | Route C (`rag_cli.py`) | Same verdicts and identical retrieval scores as on Windows |
| AMD Ryzen AI 9 HX 370, RTX 5070, Windows | Fresh install | Analyses work; uploads were unreliable (see below) |

On the last machine Ollama's model runner repeatedly terminated during embedding without leaving an error in
Ollama's or Windows' logs. We isolated several contributing factors and added defenses to the installation
that apply on every machine: embedding one chunk per request (some Ollama versions crashed when several chunks
were sent together), warming up the embedding model with a small request before each upload (the first request
after loading the model failed), unloading a crashed runner and retrying, and listing any document that is
still missing at the end. With these measures the knowledge base on that machine was completed, but we could
not identify the root cause; it appears specific to that hardware and Ollama combination, as the same
documents loaded without errors on the other machines.

## 6. Problems Encountered and Lessons Learned

| Problem | Cause | Solution |
|----------------|--------------------|--------------------|
| Model ignored the knowledge base | Open WebUI's default function-calling mode lets the model skip retrieval | Function Calling = Legacy, set automatically |
| Wrong line numbers | Rich Text Input removed blank lines from pasted code | Turned off automatically for the account |
| Invented CWE numbers | Chunks lost the document label after splitting | Label tagging of all headings (10/14 → 14/14) |
| Hidden backdoor reported as VULNERABLE | The model treated "normal program + one bad branch" as a mistake | Explicit MALICIOUS rule in the system prompt, RAG template and backdoor document |
| Knowledge sources disappeared from answers | The filter's own citation event replaced the knowledge-base sources | The filter now emits only a status line |
| Upload crashes on some machines | Ollama embedding runner instability | Sequential single-chunk embedding, warm-up, retry, missing-file check |
| Different files on different machines | Git converted line endings on Windows clones | `.gitattributes` forces LF for all text files |

The general lesson is that most of the accuracy came not from the model but from the context it receives:
numbered code, a tool report it is told how to treat, and short, consistently structured documents whose
chunks keep their labels.

## 7. Limitations

- The system analyzes source code only; it does not analyze compiled binaries.
- An 8B model has limited reasoning; long programs and subtle logic errors spread across many files are beyond
  what it can reliably follow in one analysis.
- The knowledge base covers 26 vulnerability classes and 13 malicious behaviors; a weakness outside these
  classes can still be found by the model and the data-flow filter, but without retrieved guidance.
- The evaluation set (45 cases) was written by the team; results on real-world code may differ.
- The Windows setup scripts require Docker Desktop with WSL 2; the Ollama-only route (`rag_cli.py`) is the
  fallback where Docker is not allowed.

## 8. Security and Ethics

Analyzed code is never executed: the filter only parses and decodes strings, and the model only reads text. No
data leaves the computer. The malicious test samples and knowledge-base excerpts are written as recognition
patterns, not working tools: they use reserved addresses and placeholder commands. Open WebUI runs with offline
mode on and web search and telemetry off.

## 9. Team Contributions

| Member | Course | Contributions |
|------------|----------|----------------------------------------|
| Furkan Tayyip Arfat | Scripting Languages | Static pre-scan filter; installation and configuration scripts (`install.ps1`, `configure_webui.ps1`, Linux versions); `rag_cli.py` and `rag.zip`; Open WebUI integration; evaluation runs and installation tests |
| Nehir Çelikel | Secure Coding | Vulnerability knowledge base (`knowledge-base/cwe/`, including the CWE-601 document); system prompt and model definition; built-in test cases |
| Zeynep Büşra Yılmaz | Secure Coding | Malicious behavior knowledge base (`knowledge-base/malware/`); test cases and expected results (`tests/cases/`, including `v15`, `c07`, `m09`); installation testing on her machine |

The repository is released under the MIT License.

## 10. Conclusion

OfflineSentinel shows that an 8-billion-parameter open-weight model, running on an ordinary laptop without
internet, can classify vulnerable and malicious code with high accuracy when it is given numbered code, a
static data-flow report and a well-structured knowledge base. On 45 cases the system reached 43/45 correct
verdicts and 44/45 correct CWE numbers, with every expected line and every expected document found, and the
same results on a CPU only. Installation was reduced to two scripts and a sign-up, and was verified on several
machines and fully offline.

Possible future work includes a larger and externally sourced test set, more vulnerability classes, a reranking
step for retrieval, and analysis across multiple files.

## References

[1] P. Lewis et al., "Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks," in *Advances in Neural
Information Processing Systems (NeurIPS)*, 2020.

[2] Qwen Team, "Qwen3 Technical Report," arXiv:2505.09388, 2025.

[3] Y. Zhang et al., "Qwen3 Embedding: Advancing Text Embedding and Reranking Through Foundation Models,"
arXiv:2506.05176, 2025.

[4] MITRE, "Common Weakness Enumeration (CWE)," https://cwe.mitre.org

[5] OWASP Foundation, "OWASP Top 10:2021," https://owasp.org/Top10/

[6] Ollama, https://ollama.com

[7] Open WebUI, https://openwebui.com
