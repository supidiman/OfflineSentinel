# CWE-601: URL Redirection to Untrusted Site (Open Redirect)

**Category:** Injection
**Typical severity:** Medium
**Related:** CWE-20, CWE-918 (SSRF), CWE-79, OWASP A01:2021 Broken Access Control
**Keywords:** redirect(), flask.redirect, res.redirect, header("Location: ..."), HttpResponseRedirect, sendRedirect, window.location, location.href, next=, return_url, returnTo, continue, url=, redirect_uri, RedirectResponse, Redirect::to

## CWE-601 · Definition
The application sends the browser to a URL taken from the request (query string, form field, header) without checking where it points. The attacker builds a link on the trusted domain that bounces the victim to a malicious site, which is used for phishing, stealing OAuth codes/tokens, or bypassing URL filters.

## CWE-601 · Symptoms (what you see in the code)
- A redirect function receives a request value: `redirect(request.args.get("next"))`, `res.redirect(req.query.url)`, `header("Location: " . $_GET['url'])`
- Typical parameter names: `next`, `return_url`, `returnTo`, `continue`, `url`, `redirect_uri`, `dest`, `target`, `goto`
- Login, logout, OAuth callback, language switch or "click tracking" endpoints that redirect afterwards
- Client side: `window.location = params.get("url")`, `location.href = userValue`
- Weak checks that can be bypassed:
  - `url.startswith("https://good.com")` → `https://good.com.evil.net`
  - `"good.com" in url` → `https://evil.net/?good.com`
  - Only checking for a leading `/` → `//evil.net` and `/\evil.net` are scheme-relative and leave the site
  - Blocking `http://` only → `//evil.net`, `javascript:`, `data:`

## CWE-601 · Unsafe example
```python
# Python / Flask
@app.route("/login", methods=["POST"])
def login():
    # ... check password ...
    return redirect(request.args.get("next", "/"))   # next=https://evil.net/fake-login
```

```javascript
// JavaScript / Express
app.get("/out", (req, res) => {
  res.redirect(req.query.url);                       // /out?url=https://evil.net
});
```

```php
<?php
// PHP
header("Location: " . $_GET['return_url']);          // return_url=//evil.net
exit;
```

## CWE-601 · Safe example
```python
# Python / Flask: accept only a local path
from urllib.parse import urlparse

def safe_next(target):
    u = urlparse(target or "")
    if (target and target.startswith("/") and not target.startswith("//")
            and "\\" not in target and not u.netloc and not u.scheme):
        return target
    return "/"

return redirect(safe_next(request.args.get("next")))
```

```javascript
// JavaScript / Express: allowlist of destinations, user sends only a key
const DEST = { home: "/", orders: "/orders", help: "/help" };
app.get("/out", (req, res) => res.redirect(DEST[req.query.to] || "/"));
```

```php
<?php
// PHP: exact-match allowlist of hosts
$u = parse_url($_GET['return_url'] ?? '');
$allowed = ['app.example.com'];
if (isset($u['host']) && in_array($u['host'], $allowed, true) && $u['scheme'] === 'https') {
    header("Location: " . $_GET['return_url']);
} else {
    header("Location: /");
}
exit;
```

## CWE-601 · Detection rule (step by step)
1. Source: does a request value (query, form, cookie, header such as `Referer` or `Host`) reach the redirect?
2. Sink: is it used in a redirect call (`redirect`, `res.redirect`, `header("Location: ...")`, `HttpResponseRedirect`, `sendRedirect`, `window.location`)?
3. Validation in between: is the value compared with a fixed allowlist, mapped from a key, or checked to be a local path after parsing (not by `startswith` or `in` on the raw string)?
4. If there is no check → CWE-601. If there is a check, test the bypasses: `//evil.net`, `/\evil.net`, `https://good.com.evil.net`, `https://good.com@evil.net`, leading tab/newline characters.
5. Redirect inside a login or OAuth flow (`redirect_uri`) is more serious: the attacker can receive the code or token.

## CWE-601 · False positives
- Fixed destination: `redirect("/dashboard")` or `redirect(url_for("home"))`
- Destination chosen from an allowlist (exact host or a key-to-URL map), with the user value never used as the URL
- Only a relative path is accepted: it starts with `/`, does not start with `//` or `/\`, and has no scheme or host after parsing
- The redirect target is built from a trusted server-side setting (config, database row written by an admin), not from the request
- A user value is only added to the path or query of a fixed host (`redirect("/search?q=" + quote(q))`)

## CWE-601 · Zero-day hint
In a library or framework you have not seen, look for helpers named `redirect_to`, `go_back`, `after_login`, `success_url`, `redirect_uri` that read a `next`-like request parameter. The same applies to code that echoes `Referer` back as the destination, or builds `Location` from `Host`/`X-Forwarded-Host`. Custom "is_safe_url" functions are a common weak point: read them for prefix or substring checks.

## CWE-601 · Remediation
- Do not take the full URL from the user: use fixed destinations or a key that maps to an allowlist.
- If a path is needed, accept only local paths: starts with `/`, not `//`, no backslash, no scheme/host after parsing. Framework helpers such as Django's `url_has_allowed_host_and_scheme` can be used.
- For external destinations, compare the parsed host exactly against an allowlist and require `https`.
- For OAuth, register `redirect_uri` values and match them exactly.
