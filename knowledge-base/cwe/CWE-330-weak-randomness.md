# CWE-330: Use of Insufficiently Random Values

**Category:** Crypto
**Typical severity:** Medium
**Related:** CWE-338 (weak PRNG), CWE-331 (insufficient entropy), CWE-335 (predictable seed), CWE-340
**Keywords:** random.random, random.randint, random.choice, random.seed, rand(), srand(time(NULL)), Math.random, java.util.Random, mt_rand, uniqid, time(), token, reset code, session id, OTP, nonce

## CWE-330 · Definition
Security-relevant values (session IDs, password-reset tokens, OTP codes, API keys, nonces) are generated with a predictable random generator, so the attacker can guess or reproduce them.

## CWE-330 · Symptoms
- `random` module / `rand()` / `Math.random()` / `java.util.Random` / `mt_rand` used for tokens or passwords
- Seed derived from time or PID: `srand(time(NULL))`, `random.seed(int(time.time()))`
- Short codes (4–6 digits) without rate limiting
- Tokens built from user ID + timestamp + hash (predictable inputs)

## CWE-330 · Unsafe example
```python
import random, string
def reset_token():
    return "".join(random.choice(string.ascii_letters) for _ in range(20))
```

```c
srand(time(NULL));
int otp = rand() % 1000000;
```

## CWE-330 · Safe example
```python
import secrets
def reset_token():
    return secrets.token_urlsafe(32)
```

```javascript
const token = crypto.randomBytes(32).toString("hex");
```

## CWE-330 · Detection rule
1. Find random number calls.
2. Is the value used for security (token, password, key, nonce, session, OTP, shuffle in a game with money)?
3. Is the generator a CSPRNG (`secrets`, `os.urandom`, `crypto.randomBytes`, `SecureRandom`, `/dev/urandom`, `getrandom`)?
4. Security use + non-CSPRNG → CWE-330/338.

## CWE-330 · False positives
- Random values for simulations, games without stakes, UI effects, retry jitter.

## CWE-330 · Zero-day hint
Check **where tokens are created** in reset-password, invitation and session code; predictable tokens there allow account takeover without any memory bug.

## CWE-330 · Remediation
- Use `secrets`/`os.urandom`/`crypto.randomBytes`/`SecureRandom` for all security values.
- Use at least 128 bits of randomness for tokens; expire and rate-limit short codes.
