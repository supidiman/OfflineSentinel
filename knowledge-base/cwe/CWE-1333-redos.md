# CWE-1333: Inefficient Regular Expression Complexity (ReDoS)

**Category:** Resource consumption
**Typical severity:** Medium–High
**Related:** CWE-400 (general resource consumption), CWE-185, OWASP A05:2021
**Keywords:** re.match, re.search, re.compile, re.fullmatch, regex, RegExp, new RegExp, .test(), .match(), preg_match, Pattern.compile, Regex.IsMatch, (\w+)*, (a+)+, (.*)*, (\w+\s?)*, nested quantifier, catastrophic backtracking

## CWE-1333 · Definition
In backtracking regex engines, a pattern with nested or overlapping quantifiers runs in exponential time on a specially crafted non-matching input. The attacker locks up the CPU with a short string and takes the service down.

## CWE-1333 · Symptoms
- User input is matched against a regex: `re.match(PATTERN, request.args["x"])`
- **Nested quantifier** in the pattern: `(a+)+`, `(\w+)*`, `(\w+\s?)*`, `(.*)*`, `([a-z]+)+$`
- **Overlapping alternatives** with a quantifier: `(a|a)+`, `(\w|\d)+`, `(.*a){10}`
- The user supplies **the regex itself**: `re.compile(request.args["pattern"])`, `new RegExp(input)`
- No length limit and no timeout

## CWE-1333 · Unsafe example
```python
import re
re.match(r"^(\w+\s?)*$", request.args["x"])
# x = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!" → seconds/minutes of CPU
```

```javascript
const ok = /^([a-zA-Z0-9]+)*@site\.com$/.test(req.query.mail);
```

```javascript
const r = new RegExp(req.query.q);      // the user supplies the regex
```

## CWE-1333 · Safe example
```python
import re
x = request.args["x"][:200]                     # length limit
re.fullmatch(r"[\w\s]*", x)                     # no nested quantifier
```

```javascript
const ok = /^[a-zA-Z0-9]+@site\.com$/.test(req.query.mail);
const r = new RegExp(escapeRegExp(req.query.q)); // escape the input as literal text
```

## CWE-1333 · Detection rule
1. Does the text passed to the regex function come from external input?
2. Does the pattern contain a group with a quantifier (`+`, `*`, `{n,}`) where the group itself is also quantified? (`( ... + ... )*`)
3. Or is the pattern built from external input?
4. Yes + no length limit/timeout → CWE-1333 (high confidence).

## CWE-1333 · False positives
- The pattern is simple (no nested quantifier) → safe.
- Python 3.11+ `re` still backtracks; Go `regexp`, Rust `regex` and RE2 run in linear time → ReDoS does not happen in these engines.

## CWE-1333 · Zero-day hint
This is **not a path traversal (CWE-22) or injection vulnerability**; the input passed to the regex never reaches the file system. Look only at the structure of the pattern: "is a quantified group quantified again?" In a new validation library, patterns that validate e-mails, URLs or names are the most common source of ReDoS.

## CWE-1333 · Remediation
- Remove nested quantifiers; simplify the pattern.
- Limit input length; if possible use a linear-time engine (RE2).
- Do not use user text as a regex; if needed, escape it with `re.escape`.
