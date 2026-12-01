# CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition

**Category:** Concurrency
**Typical severity:** Medium–High
**Related:** CWE-362 (general race condition), CWE-59 (symlink following), CWE-377 (insecure temporary file), CWE-664
**Keywords:** os.path.exists, os.access, access(), stat(), lstat(), open, fopen, mktemp, tempfile.mktemp, tmpnam, chmod, chown, rename, File.exists, check-then-act, balance check

## CWE-367 · Definition
The program checks the state of a resource (check), then acts on it (use). Between the two steps the attacker changes the resource: replaces the file with a symbolic link, spends a balance twice at the same time, and so on.

## CWE-367 · Symptoms
- `if os.access(path, os.W_OK): open(path, "w")` (especially in setuid / root programs)
- `if not os.path.exists(path): open(path, "w")` → a symlink can be created in between
- `tempfile.mktemp()`, C `tmpnam`/`mktemp` → predictable name, opened later
- Creating files with a fixed name in world-writable directories such as `/tmp`
- Unlocked "check, then update": `if balance >= amount: balance -= amount` (under concurrent requests)

## CWE-367 · Unsafe example
```c
if (access("/tmp/report", W_OK) == 0) {     /* check: can the real user write? */
    int fd = open("/tmp/report", O_WRONLY); /* use: meanwhile /tmp/report → /etc/passwd symlink */
    write(fd, data, n);
}
```

```python
def withdraw(account, amount):
    if account.balance >= amount:      # two requests pass here at the same time
        some_delay()
        account.balance -= amount
        account.save()
```

## CWE-367 · Safe example
```c
int fd = open("/tmp/report", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
if (fd < 0) { perror("open"); return -1; }
```

```python
import tempfile
with tempfile.NamedTemporaryFile(delete=False) as f:   # safe, random name
    f.write(data)
```

```python
# Atomic database update
cur.execute("UPDATE account SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (amount, aid, amount))
if cur.rowcount == 0: raise ValueError("insufficient balance")
```

## CWE-367 · Detection rule
1. Find a call that checks something about a resource (`exists`, `access`, `stat`, value comparison).
2. Find a call that later uses the same resource again **by name/path**.
3. Are the two steps atomic (single system call, `O_EXCL`, lock, single SQL statement)?
4. Is the resource in a shared/attacker-reachable place (`/tmp`, shared directory, concurrent requests)?
5. Not atomic + shared resource → CWE-367.

## CWE-367 · False positives
- The resource is in a private directory owned only by the process, and the program is single-threaded.
- The check only informs the user; the actual operation already handles the error.

## CWE-367 · Zero-day hint
If a **path name instead of a file descriptor (fd)** is used between check and use, there is a race window. Check and use may be in different functions or even different files; follow every place where the same path variable is used twice.

## CWE-367 · Remediation
- Instead of "check then act", use "act and handle the error" (EAFP); `O_CREAT|O_EXCL|O_NOFOLLOW`.
- After opening, check through the fd (`fstat`), not the path.
- Use locks or atomic database operations for shared state.
