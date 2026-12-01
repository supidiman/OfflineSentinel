# CWE-400: Uncontrolled Resource Consumption (DoS)

**Category:** Resource consumption
**Typical severity:** Medium–High
**Related:** CWE-770 (unbounded allocation), CWE-1333 (ReDoS), CWE-409 (compression bomb), CWE-776 (XML Billion Laughs), CWE-834 (excessive iteration)
**Keywords:** while True, recursion, re.compile, regex (a+)+, unbounded read(), request.data, large json.loads, zlib.decompress, gzip, zipfile, xml.etree, lxml resolve_entities, fork(), malloc(user_len), Thread(), new Array(n)

## CWE-400 · Definition
The application does not limit CPU, memory, disk, file descriptor or thread consumption that depends on external input. A small request makes the service unusable.

## CWE-400 · Symptoms
- Reads with no size limit: `request.get_data()`, `f.read()`, accumulating in a `socket.recv` loop
- Input-controlled allocation: `bytearray(n)`, `malloc(n)`, `[0] * n`, `new Array(n)`
- Catastrophic-backtracking regex: `(a+)+$`, `(.*a){20}`, `(\w+\s?)*$`
- Decompressing data without a limit: `zlib.decompress(data)` (zip bomb)
- XML entity expansion enabled: `lxml` `resolve_entities=True`, Java `DocumentBuilderFactory` default
- User-controlled loop/recursion bound: `for i in range(int(n))`, `fork()` loop

## CWE-400 · Unsafe example
```python
import re
EMAIL = re.compile(r"^([a-zA-Z0-9]+)*@example\.com$")
EMAIL.match(request.form["email"])     # "aaaaaaaaaaaaaaaaaaaaaaaa!" → minutes of CPU
```

```python
n = int(request.args["count"])
data = bytearray(n)                     # count = 10**12 → memory exhausted
```

## CWE-400 · Safe example
```python
EMAIL = re.compile(r"^[a-zA-Z0-9]+@example\.com$")    # no nested quantifier
email = request.form["email"][:254]
```

```python
n = min(int(request.args["count"]), 1_000_000)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
```

```python
d = zlib.decompressobj()
out = d.decompress(data, 50 * 1024 * 1024)          # at most 50 MB
if d.unconsumed_tail: raise ValueError("too large")
```

## CWE-400 · Detection rule
1. Source: external input (size, count, text passed to a regex, compressed/XML data).
2. Sink: allocation, loop bound, regex matching, decompression/parsing.
3. Is there an upper limit, timeout or size check?
4. Does a regex contain a nested quantifier (`(x+)+`, `(x*)*`, `(x|x)+`)?
5. No limit → CWE-400 (state the subtype).

## CWE-400 · False positives
- Fixed, small, developer-controlled inputs.
- A request size limit is already configured at the framework level.

## CWE-400 · Zero-day hint
Deliberate resource exhaustion **in malicious code**: fork bomb (`while True: os.fork()`, `:(){ :|:& };:`), a loop that fills the disk, spawning threads endlessly. These are not vulnerabilities but **malicious behavior** → VERDICT: MALICIOUS.

## CWE-400 · Remediation
- Put size and count limits on all inputs; use timeouts.
- Remove nested quantifiers from regexes and limit input length.
- Disable external entities and DTDs in XML (`defusedxml`).
