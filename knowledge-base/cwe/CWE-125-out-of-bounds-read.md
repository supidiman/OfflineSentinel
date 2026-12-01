# CWE-125: Out-of-bounds Read

**Category:** Memory
**Typical severity:** High
**Related:** CWE-126 (buffer over-read), CWE-127 (under-read), CWE-787 (out-of-bounds write), CWE-190, CWE-200 (information exposure)
**Keywords:** memcpy, strlen, buf[idx], pkt[len], array index, table[i], offset, length field, heartbeat, strncpy without terminator, %s on non-terminated string, ntohs

## CWE-125 · Definition
The program reads memory before the start or past the end of a buffer. The attacker leaks secrets from neighbouring memory (keys, passwords, pointers that defeat ASLR) or crashes the process.

## CWE-125 · Symptoms
- An index or length taken from input is used to **read** without comparing it to the real buffer size: `return table[idx];`, `memcpy(out, data + off, n);`
- Echo/reply code that trusts a length field in the request (Heartbleed pattern): `memcpy(reply, payload, claimed_len)`
- `strlen`, `printf("%s")`, `strcpy` on a buffer that may not be NUL-terminated (e.g. after `strncpy` or `read`)
- Lower bound missing: `if (idx < SIZE) return arr[idx];` with signed `idx` (negative index)
- Loop reading `i <= n` (off-by-one read)

## CWE-125 · Unsafe example
```c
/* reply echoes back 'len' bytes of the client's payload */
uint16_t len = ntohs(req->len);             /* claimed length */
memcpy(resp->data, req->payload, len);      /* real payload may be only 1 byte */
send(s, resp, len + 3, 0);                  /* leaks up to 64 KB of heap */
```

```c
int get(int idx) {
    static int table[16];
    if (idx < 16) return table[idx];        /* idx = -5 reads before the array */
    return -1;
}
```

## CWE-125 · Safe example
```c
uint16_t len = ntohs(req->len);
if (len > received - HDR_SIZE) return -1;   /* compare with what was actually received */
memcpy(resp->data, req->payload, len);
```

```c
int get(size_t idx) {
    static int table[16];
    if (idx >= sizeof(table) / sizeof(table[0])) return -1;
    return table[idx];
}
```

## CWE-125 · Detection rule
1. Find reads from buffers: indexing, `memcpy` source, `strlen`, `%s`, pointer arithmetic `p + off`.
2. Where do the index/offset/length come from? Network, file, user → suspicious.
3. Is the value compared with the **actual** amount of valid data (not a claimed length)?
4. Are both lower (>= 0) and upper (< size) bounds enforced, with the right signedness?
5. Missing or wrong check → CWE-125. If data is also written past the end → CWE-787.

## CWE-125 · False positives
- The index comes from a loop over `sizeof(arr)/sizeof(arr[0])` with `<`.
- The length was validated against the received byte count earlier and not modified since.

## CWE-125 · Zero-day hint
Look for **two different lengths** for the same data: the length the sender claims and the length that was received. Bugs appear when the code uses the claimed one. Parsers of TLV/ASN.1/image headers are the classic location.

## CWE-125 · Remediation
- Track the real buffer length next to the pointer and check every read against it.
- Use unsigned index types and check both bounds; ensure strings are terminated before string functions.
- Zero sensitive memory after use so that over-reads leak less.
