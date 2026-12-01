# CWE-798: Use of Hard-coded Credentials

**Category:** Authentication
**Typical severity:** High
**Related:** CWE-259 (hard-coded password), CWE-321 (hard-coded cryptographic key), CWE-522, OWASP A07:2021 Identification and Authentication Failures
**Keywords:** password =, passwd, pwd, secret, api_key, apikey, token, SECRET_KEY, private_key, BEGIN RSA PRIVATE KEY, AKIA, connection string, Authorization: Bearer, jdbc:, mongodb://user:pass@

## CWE-798 · Definition
A password, API key, token or cryptographic key is written into the source code as a constant. Anyone who sees the code (or the compiled file) gets it; the key cannot be changed and is the same on every installation.

## CWE-798 · Symptoms
- Assignments such as `PASSWORD = "..."`, `api_key = "sk-..."`, `SECRET_KEY = "dev"`
- Connection strings containing credentials: `postgres://admin:1234@db/app`
- `if password == "admin123":` → hard-coded backdoor password
- PEM blocks: `-----BEGIN PRIVATE KEY-----`
- Long, random-looking, high-entropy string constants (32+ characters, base64/hex)
- Known prefixes: `AKIA` (AWS), `ghp_` (GitHub), `xox` (Slack), `sk_live_` (Stripe)

## CWE-798 · Unsafe example
```python
DB_URL = "mysql://root:Passw0rd!@10.0.0.5/customers"
JWT_SECRET = "secret"

def login(user, password):
    if user == "service" and password == "Maint2024":   # hidden backdoor
        return True
    return db_check(user, password)
```

## CWE-798 · Safe example
```python
import os
DB_URL = os.environ["DB_URL"]
JWT_SECRET = os.environ["JWT_SECRET"]     # startup should fail if missing

def login(user, password):
    return db_check(user, password)       # every account goes through the same check
```

## CWE-798 · Detection rule
1. Look for string constants assigned to variables whose names mean password/key/token/secret.
2. Look for comparisons with a constant string in authentication functions (`== "..."`).
3. Flag high-entropy string constants and known key prefixes.
4. Drop the finding if the value is empty, `"changeme"`, or read from `os.environ` / a config file.

## CWE-798 · False positives
- Obviously fake values in test files (`"test"`, `"dummy"`, `"xxx"`) → low.
- A form field name such as `password_field = "password"` → not a vulnerability.
- A hashed password constant (bcrypt `$2b$...`) → still bad practice but less critical.

## CWE-798 · Zero-day hint
A hard-coded credential may be a **backdoor**: a branch that comes before the normal authentication flow and bypasses everything with a special user name/password/header (`X-Debug: 1`). If you see "an early `return True` independent of the main path" in an authentication function, also evaluate it as malicious intent.

## CWE-798 · Remediation
- Read secrets from environment variables or a secret manager.
- Revoke the leaked key and generate a new one (deleting it from the code is not enough; it stays in git history).
- Remove backdoor branches; every user must go through the same authentication.
