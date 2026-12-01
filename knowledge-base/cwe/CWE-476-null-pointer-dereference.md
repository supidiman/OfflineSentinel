# CWE-476: NULL Pointer Dereference

**Category:** Memory
**Typical severity:** Medium
**Related:** CWE-252 (unchecked return value), CWE-690 (unchecked return value to NULL dereference), CWE-416
**Keywords:** malloc, calloc, realloc, fopen, strchr, strstr, getenv, find, lookup, NULL, nullptr, -> , None, AttributeError

## CWE-476 · Definition
The program dereferences a pointer that can be NULL. In user-space this usually crashes the process (denial of service); in kernels or embedded systems it can be exploitable.

## CWE-476 · Symptoms
- Return value of `malloc`, `calloc`, `realloc`, `fopen`, `getenv`, `strchr`, `strstr`, a lookup function used without a NULL check
- `p = realloc(p, n)` (on failure the original pointer is lost and `p` is NULL)
- Checking for NULL **after** the pointer was already used
- Python/Java: method called on the result of `dict.get`, `re.match`, `find()` without checking for `None`/`null`

## CWE-476 · Unsafe example
```c
char *home = getenv("HOME");
char path[256];
snprintf(path, sizeof(path), "%s/.cfg", home);    /* fine */
char *p = strchr(home, '/');                      /* home may be NULL → crash */
```

```c
struct conf *c = malloc(sizeof(*c));
c->port = 8080;                                   /* malloc may return NULL */
```

## CWE-476 · Safe example
```c
char *home = getenv("HOME");
if (home == NULL) return -1;
```

```c
struct conf *c = malloc(sizeof(*c));
if (!c) return -ENOMEM;
c->port = 8080;
```

## CWE-476 · Detection rule
1. Find calls that can return NULL/None/null.
2. Is the result checked before dereference (`->`, `*p`, `p[i]`, passing to a function that dereferences)?
3. Can an attacker make the call fail or return nothing (missing header, unknown key, huge allocation)?
4. Unchecked dereference → CWE-476. If the attacker can trigger it remotely, severity rises (DoS).

## CWE-476 · False positives
- Allocation wrappers that abort on failure (`xmalloc`) never return NULL.
- The value is guaranteed by an earlier check on all paths.

## CWE-476 · Zero-day hint
Look for lookups keyed by **attacker input** (`find_user(name)`, `get_header("X-...")`, `config[key]`) whose result is used directly; sending an unknown key crashes the service.

## CWE-476 · Remediation
- Check every return value that can be NULL; fail cleanly.
- Use `tmp = realloc(p, n); if (!tmp) {...} p = tmp;`.
- In Python/Java handle `None`/`null` or use `Optional`.
