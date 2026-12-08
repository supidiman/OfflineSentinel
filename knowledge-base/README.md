# OfflineSentinel Knowledge Base (RAG)

Owners: Nehir Çelikel (Secure Coding): `cwe/` vulnerability classes · Zeynep Yılmaz (Secure Coding): `malware/` malicious behavior catalog.

## Folder structure
```
knowledge-base/
├── 00-TEMPLATE.md               ← copy this when writing a new CWE document (do NOT upload to RAG)
├── README.md                    ← this file (do NOT upload to RAG)
├── tag_headings.py              ← adds the document label to ## headings (run before uploading)
├── cwe/                         ← 27 files: decision guide + 26 weakness classes
│   ├── 00-CWE-DECISION-GUIDE.md     function → CWE table + analysis order
│   ├── Injection:   CWE-078 command, CWE-089 SQL, CWE-079 XSS, CWE-094 code, CWE-1336 template,
│   │                CWE-918 SSRF, CWE-611 XXE, CWE-601 open redirect
│   ├── Memory:      CWE-787 OOB write, CWE-125 OOB read, CWE-190 integer overflow, CWE-416 use after free,
│   │                CWE-476 NULL dereference, CWE-134 format string
│   ├── Files:       CWE-022 path traversal, CWE-434 file upload, CWE-367 TOCTOU
│   ├── Auth:        CWE-287 authentication, CWE-862 authorization/IDOR, CWE-798 hard-coded credentials
│   ├── Crypto:      CWE-327 weak crypto, CWE-330 weak randomness, CWE-295 TLS validation
│   └── Other:       CWE-502 deserialization, CWE-1333 ReDoS, CWE-400 resource exhaustion
└── malware/                     ← 14 files: decision guide + 13 behaviors
    ├── 00-MALWARE-DECISION-GUIDE.md  indicator → behavior table, VULNERABLE vs MALICIOUS rules
    └── MAL-*.md   reverse shell, ransomware, dropper, data theft, persistence, spyware, obfuscated payload,
                   backdoor, destructive code (wiper/logic bomb), cryptominer, process injection, evasion,
                   exploit payload
```

## Uploading to Open WebUI
Automatic: `setup/configure_webui.ps1` creates `OfflineSentinel-KB` and uploads every `.md` file of `cwe/` and
`malware/` (see **`INSTALL.md`**, step 3). Files already uploaded are skipped, so after adding a document just run
it again.

By hand (INSTALL.md, Appendix B5):
1. Workspace → Knowledge → **+** → name: `OfflineSentinel-KB`.
2. Drag and drop **all 41 `.md` files** from `cwe/` and `malware/` (not this README or the template).
3. Document settings come from `setup/start_webui.ps1` (embedding `qwen3-embedding:0.6b`, chunks 1000/150,
   Top K 4, custom RAG template, query prefix). Changes in the Admin Panel do not persist.
4. If the embedding model changes, delete the files from the knowledge base and upload them again.

## Adding or changing a document
1. CWE: copy `00-TEMPLATE.md` → `cwe/CWE-<number>-<name>.md`.
   Malware: copy any `malware/MAL-*.md` (headings: Definition, Indicators, Malicious pattern (excerpt),
   Benign look-alike, Detection rule, Zero-day hint, Verdict and reporting) and start the title with
   `# <Behavior name>: ...`.
2. **Tag the headings:**
   ```powershell
   python -I tag_headings.py cwe malware
   ```
   Every `## Symptoms` heading becomes `## CWE-79 · Symptoms` (or `## Ransomware · Indicators`).
   **Mandatory:** Open WebUI splits documents into chunks at `##` headings; without the tag the CWE number
   does not appear in the chunk and the model invents one (CWE accuracy 10/14 untagged, 14/14 tagged).
3. New file: run `setup/configure_webui.ps1` again (it uploads only what is missing). Changed file: delete it from
   the knowledge base in Open WebUI first, then run the script again.
4. Run `python -I tests/rag_test.py --llm --static` and check that the results did not get worse.

## Writing rules
- Every file uses the same headings in the same order; one file = one class/behavior; under 150 lines.
- Code examples are short and include both the unsafe/malicious and the safe/benign version.
- Malware excerpts are **patterns for recognition**, not working tools: placeholders instead of real hosts.
- Put real API names on the "Keywords" line: retrieval matches on them.
- The "Benign look-alike" / "False positives" sections are as important as the bad examples: they stop the
  model from calling normal code MALICIOUS.

## Possible next documents
CWE-352 CSRF, CWE-601 open redirect, CWE-532 secrets in logs, CWE-770 missing rate limit,
CWE-1321 prototype pollution, supply-chain behaviors (typosquatting, install hooks).
