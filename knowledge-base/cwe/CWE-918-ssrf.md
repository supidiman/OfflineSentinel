# CWE-918: Server-Side Request Forgery (SSRF)

**Category:** Injection
**Typical severity:** High
**Related:** CWE-601 (open redirect), CWE-611, OWASP A10:2021 SSRF
**Keywords:** requests.get(url), urlopen, httpx, curl_exec, file_get_contents($url), fetch(url), axios.get, http.get, new URL, HttpClient, webhook, callback_url, image_url, proxy, 169.254.169.254, localhost, 127.0.0.1, gopher://, file://

## CWE-918 · Definition
The server fetches a URL chosen by the user. The attacker makes the server request internal services (admin panels, databases, cloud metadata at `169.254.169.254`) or local files, bypassing the firewall.

## CWE-918 · Symptoms
- URL or host from the request passed to an HTTP client: `requests.get(request.args["url"])`
- Features like "import from URL", webhooks, link previews, PDF/image renderers, proxies
- Validation only by string prefix (`url.startswith("https://good.com")` → `https://good.com.evil.net`) or by resolving once and fetching later (DNS rebinding)
- Redirects followed automatically after validation

## CWE-918 · Unsafe example
```python
@app.route("/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text     # url = http://169.254.169.254/latest/meta-data/
```

```php
echo file_get_contents($_GET['img']);             // also file:///etc/passwd
```

## CWE-918 · Safe example
```python
ALLOWED_HOSTS = {"images.example.com"}
u = urllib.parse.urlparse(request.args.get("url", ""))
if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
    abort(400)
r = requests.get(u.geturl(), timeout=5, allow_redirects=False)
```

## CWE-918 · Detection rule
1. Find outbound requests (HTTP clients, `file_get_contents`, `curl`).
2. Does any part of the URL (scheme, host, port, path) come from input?
3. Is there an allowlist of hosts **after parsing**, a scheme check, and are redirects disabled?
4. No → CWE-918.

## CWE-918 · False positives
- Only the path/query of a fixed host is user-controlled and properly encoded (lower risk; check for path tricks).

## CWE-918 · Zero-day hint
Any feature that "fetches something for the user" is a candidate. Also check internal service-to-service calls that build URLs from request fields (`f"http://{service}/api"`).

## CWE-918 · Remediation
- Allowlist hosts and schemes; block private/link-local IP ranges after DNS resolution.
- Disable redirects; use a separate egress proxy with its own allowlist.
