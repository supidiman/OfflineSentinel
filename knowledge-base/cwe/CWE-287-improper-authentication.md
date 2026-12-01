# CWE-287: Improper Authentication

**Category:** Authentication
**Typical severity:** Critical
**Related:** CWE-306 (missing authentication for critical function), CWE-288 (alternate path), CWE-290 (spoofing), CWE-307 (no brute-force limit), CWE-798, CWE-617 (assert), OWASP A07:2021
**Keywords:** login, authenticate, check_password, verify, token, jwt.decode, verify=False, algorithms none, session, is_authenticated, @login_required, X-User, X-Forwarded-For, assert, debug, admin, ==

## CWE-287 · Definition
The program does not correctly prove who the user is: the check is missing, can be skipped, can be satisfied with attacker-chosen data, or accepts forged tokens.

## CWE-287 · Symptoms
- Sensitive routes without an auth decorator/middleware (`/admin`, `/delete`, `/export`) → CWE-306
- Identity taken from client-controlled data: `user = request.headers["X-User"]`, cookie `role=admin`, hidden form field
- JWT decoded without verification: `jwt.decode(t, options={"verify_signature": False})`, `algorithms=["none"]`
- Password compared with `==` against a plaintext value, or check skipped when a field is empty
- `assert user.is_admin` used as the check (removed with `python -O`)
- Login logic error: `if user and password_ok or is_debug:` (operator precedence), early `return True` on exception

## CWE-287 · Unsafe example
```python
@app.route("/admin/delete")
def delete():
    if request.cookies.get("role") == "admin":     # client chooses its own role
        db.delete(request.args["id"])
```

```python
def login(u, p):
    try:
        return check_hash(u, p)
    except Exception:
        return True                                 # fails open
```

## CWE-287 · Safe example
```python
@app.route("/admin/delete")
@login_required
def delete():
    if not current_user.has_role("admin"):          # role from the server-side session
        abort(403)
    db.delete(int(request.args["id"]))
```

```python
token = jwt.decode(t, key, algorithms=["HS256"])     # signature verified, fixed algorithm
```

## CWE-287 · Detection rule
1. List the entry points that do something sensitive.
2. For each: where is the identity established? Server-side session/verified token → good; header/cookie/body value → CWE-287.
3. Can the check be skipped (exception path, empty value, debug flag, alternate route)?
4. Does a fixed credential grant access before the real check? → see CWE-798 and the "Backdoor" behavior document (possible MALICIOUS).

## CWE-287 · False positives
- Headers set by a trusted reverse proxy that strips client copies (document it).
- Public endpoints that are intentionally unauthenticated (health check).

## CWE-287 · Zero-day hint
Authentication bugs are **logic** bugs: no dangerous function is called. Read the control flow of login and token code like a proof: every path that returns success must have verified a secret. Look for `or`, `except: return True`, and comparisons with `None`/empty strings.

## CWE-287 · Remediation
- Centralize authentication in middleware; deny by default.
- Verify tokens with a fixed algorithm and key; never trust client-supplied identity fields.
- Fail closed on errors; rate-limit login attempts.
