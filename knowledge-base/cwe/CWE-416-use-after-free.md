# CWE-416: Use After Free

**Category:** Memory
**Typical severity:** Critical
**Related:** CWE-415 (double free), CWE-825 (expired pointer dereference), CWE-672, CWE-476
**Keywords:** free, delete, realloc, dangling pointer, close, release, refcount, callback, list removal, session->user, p = NULL

## CWE-416 · Definition
Memory is used after it has been freed. The freed block may already be reused for attacker-controlled data, so reading or writing through the dangling pointer leads to crashes, data corruption or code execution (e.g. a fake function pointer in the reused memory). Freeing the same pointer twice (CWE-415) corrupts the allocator in the same way.

## CWE-416 · Symptoms
- `free(p);` followed by `p->field`, `p[i]`, `use(p)` on any later path (often error paths)
- The pointer is not set to `NULL` after `free`, and other copies of it (in lists, structs, callbacks) still exist
- `free(p)` in a cleanup/error branch and again at the end of the function → double free
- `realloc(p, n)` result assigned to another variable while `p` keeps being used
- Object freed inside a callback/event handler while the caller still holds it

## CWE-416 · Unsafe example
```c
void logout(struct session *s) {
    free(s->user);
    if (s->audit)
        log_event("logout", s->user->name);   /* use after free */
}
```

```c
char *buf = malloc(64);
if (read_data(buf) < 0) {
    free(buf);
    goto out;
}
...
out:
    free(buf);                               /* double free on the error path */
```

## CWE-416 · Safe example
```c
void logout(struct session *s) {
    if (s->audit)
        log_event("logout", s->user->name);  /* use before free */
    free(s->user);
    s->user = NULL;                          /* no dangling pointer */
}
```

```c
char *buf = malloc(64);
if (!buf) return -1;
int rc = read_data(buf);
free(buf);                                   /* single owner, single free */
return rc;
```

## CWE-416 · Detection rule
1. Find every `free`/`delete`/`release` of a pointer variable or struct field.
2. Follow **all** paths after it (including `goto`, error branches, loop iterations).
3. Is the same pointer (or an alias) dereferenced, passed to a function, or freed again before being reassigned?
4. Yes → CWE-416 (use) or CWE-415 (second free).

## CWE-416 · False positives
- The pointer is reassigned (`p = malloc(...)` or `p = NULL`) before the next use.
- Only the pointer value is compared/logged (no dereference); still bad practice.

## CWE-416 · Zero-day hint
UAF bugs live in **ownership confusion**: two structures point to the same object and both think they own it, or an error path frees something that the caller frees again. Check functions that "consume" a pointer argument and see whether the caller keeps using it.

## CWE-416 · Remediation
- Set pointers to `NULL` right after freeing; give every object one clear owner.
- Free in one place (single exit/cleanup block); use reference counting for shared objects.
- In C++ use `std::unique_ptr`/`std::shared_ptr` instead of raw `delete`.
