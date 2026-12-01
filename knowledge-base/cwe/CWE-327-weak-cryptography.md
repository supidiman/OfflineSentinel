# CWE-327: Broken or Risky Cryptographic Algorithm (Weak Hash / Cipher)

**Category:** Crypto
**Typical severity:** Medium
**Related:** CWE-328 (weak hash), CWE-916 (password hash with insufficient effort), CWE-326 (inadequate key size), CWE-329 (predictable IV), CWE-321 (hard-coded key), OWASP A02:2021
**Keywords:** md5, sha1, hashlib.md5, DES, 3DES, RC4, Blowfish, ECB, AES.MODE_ECB, Cipher.getInstance("AES"), static IV, iv = b"\x00", sha256(password), base64 as encryption, xor encryption, RSA 1024

## CWE-327 · Definition
The program protects data with an algorithm or mode that is broken or used incorrectly, so the protection can be removed: password hashes are cracked quickly, encrypted data reveals patterns, signatures can be forged.

## CWE-327 · Symptoms
- Passwords stored with `md5`, `sha1`, or a single fast `sha256` (no salt, no work factor)
- Ciphers `DES`, `3DES`, `RC4`; block mode `ECB`; Java `Cipher.getInstance("AES")` (defaults to ECB)
- Fixed or zero IV/nonce, nonce reuse with CTR/GCM
- "Encryption" by base64, XOR with a constant key, or a home-made algorithm
- Short keys (RSA < 2048, AES key derived from a short password without a KDF)

## CWE-327 · Unsafe example
```python
import hashlib
def store(user, pw):
    db.save(user, hashlib.md5(pw.encode()).hexdigest())   # cracked in seconds
```

```java
Cipher c = Cipher.getInstance("AES");   // AES/ECB/PKCS5Padding
c.init(Cipher.ENCRYPT_MODE, key);
```

## CWE-327 · Safe example
```python
import bcrypt
def store(user, pw):
    db.save(user, bcrypt.hashpw(pw.encode(), bcrypt.gensalt()))
```

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
nonce = os.urandom(12)                      # new random nonce for every message
ct = AESGCM(key).encrypt(nonce, data, None)
```

## CWE-327 · Detection rule
1. Find hashing/encryption calls and identify algorithm, mode, key and IV source.
2. Is the purpose password storage? → needs bcrypt/scrypt/argon2/PBKDF2 with salt.
3. Is the cipher/mode weak (DES, RC4, ECB) or the IV fixed/reused? → CWE-327/329.
4. Is the key hard-coded? → also CWE-321/798.

## CWE-327 · False positives
- MD5/SHA1 used for non-security purposes (cache keys, file deduplication, ETags); report as low or not at all.
- HMAC-SHA1 is still acceptable in some protocols (TOTP).

## CWE-327 · Zero-day hint
Look for crypto that is **homemade**: loops with `^`, custom "scramble" functions, base64 called "encrypt". Also check that random values used as keys/IVs come from a CSPRNG (see CWE-330).

## CWE-327 · Remediation
- Passwords: bcrypt/argon2id/scrypt. Data: AES-GCM or ChaCha20-Poly1305 with random nonces.
- Use well-reviewed libraries; never invent algorithms; keep keys outside the code.
