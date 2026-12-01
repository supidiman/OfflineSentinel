# CWE-XXX: <Name of the weakness class>

<!-- This file is a template. Every new document must use these headings IN THE SAME ORDER.
     Rules:
     - One file = one weakness class. Keep the file under 150 lines (keeps RAG chunks focused).
     - The title line must contain the CWE number and name (retrieval weighs the title heavily).
     - Keep code examples short (5-15 lines) and add a language tag.
     - The "Keywords" line raises the chance of a retrieval match: list real API names.
     - After writing, run `python -I tag_headings.py` so every "## " heading carries the CWE number. -->

**Category:** <Injection | Memory | File system | Crypto | Authentication | Resource consumption | Concurrency | Code execution>
**Typical severity:** <Critical | High | Medium | Low>
**Related:** CWE-..., OWASP A0x:2021
**Keywords:** <function/API names, comma separated>

## Definition
1-3 sentences: what the weakness is and what the attacker gains.

## Symptoms (what you see in the code)
- Dangerous functions / patterns (per language)

## Unsafe example
```python
# vulnerable code
```

## Safe example
```python
# fixed code
```

## Detection rule (step by step)
1. Source: where does the user input come from?
2. Sink: which dangerous function does it reach?
3. Is there validation / sanitization in between?
4. If not → this CWE. If yes → check whether the validation can be bypassed.

## False positives
- When is this pattern harmless?

## Zero-day hint
How do you recognize this class in a library or codebase you have never seen?

## Remediation
Short, actionable item(s).
