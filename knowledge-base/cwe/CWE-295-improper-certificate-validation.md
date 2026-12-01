# CWE-295: Improper Certificate Validation

**Category:** Crypto
**Typical severity:** High
**Related:** CWE-297 (host mismatch), CWE-319 (cleartext transmission), OWASP A02:2021
**Keywords:** verify=False, ssl._create_unverified_context, CERT_NONE, check_hostname = False, InsecureRequestWarning, rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0, TrustAllCerts, X509TrustManager, HostnameVerifier, curl -k, --insecure, CURLOPT_SSL_VERIFYPEER 0

## CWE-295 · Definition
The program uses TLS but does not verify the server certificate or hostname. A network attacker can impersonate the server (man-in-the-middle) and read or modify all traffic, including credentials and downloaded code.

## CWE-295 · Symptoms
- Python: `requests.get(url, verify=False)`, `ssl._create_unverified_context()`, `ctx.verify_mode = ssl.CERT_NONE`, `check_hostname = False`
- Node: `rejectUnauthorized: false`, `process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"`
- Java: custom `X509TrustManager` with empty `checkServerTrusted`, `HostnameVerifier` returning `true`
- C/PHP: `CURLOPT_SSL_VERIFYPEER` / `VERIFYHOST` set to 0; shell `curl -k`
- Warnings disabled: `urllib3.disable_warnings(InsecureRequestWarning)`

## CWE-295 · Unsafe example
```python
import requests, urllib3
urllib3.disable_warnings()
r = requests.post("https://api.bank.local/pay", json=data, verify=False)
```

```java
TrustManager[] trustAll = { new X509TrustManager() {
    public void checkServerTrusted(X509Certificate[] c, String a) { }   // accepts everything
    ...
}};
```

## CWE-295 · Safe example
```python
r = requests.post("https://api.bank.local/pay", json=data, verify="/etc/ssl/internal-ca.pem")
```

## CWE-295 · Detection rule
1. Find TLS client configuration and HTTP calls.
2. Is verification disabled or replaced with an accept-all implementation?
3. Is sensitive data or code transferred over that connection? → higher severity.
4. Disabled verification → CWE-295.

## CWE-295 · False positives
- Test code clearly limited to localhost; still flag with low confidence if it can reach production.

## CWE-295 · Zero-day hint
In malware, `verify=False` combined with a hard-coded domain/IP and data upload is a sign of a command-and-control channel, not just a mistake. Check the rest of the behavior.

## CWE-295 · Remediation
- Keep default verification; pin a private CA bundle if needed.
- Never ship accept-all trust managers or `-k` in scripts.
