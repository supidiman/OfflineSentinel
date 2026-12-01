# CWE Decision Guide: Dangerous Function → Likely CWE

**Purpose:** Help the model quickly find which CWE document to consult when it sees a suspicious call in the code.
**Keywords:** which CWE, mapping, sink, dangerous function, verdict, classification

## CWE Decision Guide · Sink → CWE table
| Pattern in the code | Likely CWE | Note |
|---|---|---|
| os.system, subprocess shell=True, popen, system(), exec(), child_process.exec, shell_exec | CWE-78 | If the command string is built from a variable |
| execute(f"..."), "SELECT ..." + x, mysqli_query, knex.raw, raw() | CWE-89 | If there is no parameter binding |
| open(BASE + x), os.path.join(BASE, x), send_file, fopen, include, extractall | CWE-22 | If there is no canonical path check |
| pickle.loads, yaml.load, torch.load, readObject, unserialize, BinaryFormatter | CWE-502 | Data from an untrusted source |
| strcpy, strcat, sprintf, gets, memcpy(len from input), buf[idx] | CWE-787 | If there is no bounds check |
| innerHTML, document.write, \|safe, Markup, dangerouslySetInnerHTML, echo $_GET | CWE-79 | If there is no escaping |
| eval, exec, compile, new Function, __import__(x), render_template_string(x) | CWE-94 | If input is interpreted as code |
| password = "...", api_key = "...", == "FixedPassword" | CWE-798 | Embedded secret / backdoor |
| re.match/RegExp + nested quantifier like (\w+)*, (a+)+, new RegExp(input) | CWE-1333 | ReDoS; NOT a path traversal issue |
| bytearray(n), zlib.decompress, unbounded read(), fork loop | CWE-400 | If there is no upper limit |
| access()/exists() then open(), mktemp, unlocked balance check | CWE-367 | If check and use are not atomic |
| malloc(n * size), len + 1, total - hdr, int length checked only with > | CWE-190 | Size arithmetic on input without range check |
| arr[idx], memcpy(out, p + off, n) READING with a claimed length | CWE-125 | Read past the real data (leak) |
| free(p) then p->x / use(p) / free(p) again | CWE-416 / CWE-415 | Use after free / double free |
| malloc/getenv/strchr/find result used without NULL check | CWE-476 | Crash (DoS) |
| printf(var), syslog(prio, var), fprintf(fp, var) | CWE-134 | Format string from input |
| identity from header/cookie, jwt verify off, except: return True, assert for auth | CWE-287 | Authentication logic |
| get(id) / WHERE id = ? with no owner/role check | CWE-862 | IDOR / missing authorization |
| md5/sha1 for passwords, DES/RC4/ECB, fixed IV, xor "encryption" | CWE-327 | Weak crypto |
| random/rand/Math.random for tokens, srand(time) | CWE-330 | Predictable security values |
| verify=False, CERT_NONE, rejectUnauthorized:false, trust-all | CWE-295 | TLS not verified |
| save(upload.filename), move_uploaded_file with client name | CWE-434 | Web shell upload |
| XML parser on input without disabling DTD/entities | CWE-611 | XXE |
| requests.get(user_url), file_get_contents($url), fetch(url) | CWE-918 | SSRF |
| render_template_string(input), Template(input) | CWE-1336 | Template injection |
| reverse shell, ransomware, dropper, stealer, persistence, obfuscated exec | see malware/ documents | Intent → MALICIOUS |

## CWE Decision Guide · Analysis order (for every piece of code)
1. **Language and entry points:** `main`, HTTP routes, `argv`, `input()`, `recv`, file reads.
2. **List the sinks:** Find the functions from the table above, with line numbers.
3. **Data flow:** For each sink, trace backwards whether the argument comes from an entry point (variable assignments, function parameters, wrappers).
4. **Is there a defense:** Validation, escaping, parameter binding, bounds checks. Can the defense be bypassed?
5. **Consult the knowledge base:** Apply the "Detection rule" and "False positives" sections of the matching CWE document.
6. **Intent:** Is this a mistake (VULNERABLE) or deliberate (MALICIOUS)? Signs of intent: obfuscation, network connection + command execution, persistence, mass file encryption, backdoor password.

## CWE Decision Guide · Verdict criteria
- **CLEAN:** No external input reaches any sink, or every path is properly defended.
- **VULNERABLE:** External input reaches at least one sink without a defense; the code has a legitimate purpose.
- **MALICIOUS:** The code itself was written to cause harm (exploit payload, reverse shell, ransomware, data exfiltration, obfuscated payload). It may also contain vulnerabilities; report both.

## CWE Decision Guide · Confidence level
- **High:** The source → sink flow is fully visible and there is no defense.
- **Medium:** The sink is dangerous but it is not certain that the input comes from outside (it may come from another file).
- **Low:** Only bad practice; no exploitation path is visible.

## CWE Decision Guide · Rules
- Do **not invent** a CWE number you cannot find in the knowledge base; write "CWE undetermined, class: ...".
- Never run the code; only read it and reason.
- If you see a pattern outside the table, ask the same question: "Does external input reach a dangerous operation without validation?" Zero-day vulnerabilities are usually a new disguise of a known class.
