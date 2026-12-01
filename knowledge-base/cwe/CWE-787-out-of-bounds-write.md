# CWE-787: Out-of-bounds Write (Buffer Overflow)

**Category:** Memory
**Typical severity:** Critical
**Related:** CWE-120 (classic buffer overflow), CWE-121 (stack), CWE-122 (heap), CWE-125 (out-of-bounds read), CWE-193 (off-by-one), CWE-190
**Keywords:** strcpy, strcat, sprintf, vsprintf, gets, scanf %s, memcpy, memmove, strncpy, read(), recv(), fgets, array index, alloca, malloc

## CWE-787 · Definition
The program writes past the end (or before the start) of an allocated memory area. On the stack the return address is overwritten, on the heap a neighbouring object/metadata; the result is a crash or code execution by the attacker.

## CWE-787 · Symptoms
- Functions without bounds checks: `gets`, `strcpy`, `strcat`, `sprintf`, `scanf("%s")`
- `memcpy(dst, src, len)` → `len` comes from external input and is not compared with `sizeof(dst)`
- `<=` in a loop: `for (i = 0; i <= N; i++) buf[i] = ...` (off-by-one)
- `strncpy(dst, src, sizeof(dst))` → the `\0` terminator is not added
- Trusting the length field in packet parsers: `len = pkt[0]; memcpy(buf, pkt+1, len);`
- User-controlled array index: `table[idx] = x;` (no lower/upper bound check, negative index)

## CWE-787 · Unsafe example
```c
void greet(const char *name) {
    char buf[32];
    strcpy(buf, name);               /* overflows the stack if name is longer than 32 bytes */
    printf("Hello %s\n", buf);
}
```

```c
uint8_t hdr[4]; uint8_t data[64];
recv(s, hdr, 4, 0);
uint32_t n = *(uint32_t*)hdr;        /* attacker controlled */
recv(s, data, n, 0);                 /* n > 64 → overflow */
```

## CWE-787 · Safe example
```c
void greet(const char *name) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%s", name);   /* truncates, always ends with \0 */
    printf("Hello %s\n", buf);
}
```

```c
if (n > sizeof(data)) { close(s); return -1; }
recv(s, data, n, 0);
```

## CWE-787 · Detection rule
1. Find the size of the target buffer (`char buf[N]`, `malloc(N)`).
2. Find the amount of data written (source length, `len`, loop bound).
3. Does the amount written depend on external input?
4. Is there an `amount <= N` check (terminator included) before writing? Can the check be bypassed by a signed/unsigned mix?
5. No check or a broken check → CWE-787.

## CWE-787 · False positives
- `strcpy(buf, "constant")` and the constant text is smaller than the buffer → safe.
- The length was validated earlier and no modifying code runs in between.

## CWE-787 · Zero-day hint
Hidden overflows usually live in **arithmetic**: `malloc(n * sizeof(T))` (multiplication overflows → small area), `len - hdr_size` (huge number when unsigned if len < hdr_size), an `int` length converted to `size_t`. Check every line that computes a length for CWE-190 as well.

## CWE-787 · Remediation
- Use `snprintf`, `strlcpy`, `fgets` instead of `strcpy/strcat/sprintf/gets`.
- Always compare lengths with the target size; use unsigned types and check arithmetic overflow.
- Compiler protections: `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, ASLR, NX.
