# CWE-190: Integer Overflow or Wraparound

**Category:** Memory
**Typical severity:** High
**Related:** CWE-191 (integer underflow), CWE-195 (signed to unsigned conversion), CWE-681, CWE-787, CWE-680 (overflow to buffer overflow)
**Keywords:** malloc(n * size), calloc, realloc, size_t, int len, unsigned, uint32_t, ntohl, ntohs, atoi, strtol, len - header, count * sizeof, width * height, offset + length

## CWE-190 · Definition
An arithmetic operation produces a value larger (or smaller) than the type can hold and silently wraps around. When the wrapped value is used as a size, index or loop bound, a small allocation is followed by a large write (heap overflow), or a security check passes when it should fail.

## CWE-190 · Symptoms
- Size computed by multiplication or addition before allocation: `malloc(count * sizeof(T))`, `malloc(w * h * 4)`, `malloc(len + 1)` with `len` from input
- Subtraction on unsigned types: `size_t body = total - HDR;` when `total < HDR` → huge number
- Signed length compared only against an upper bound: `int len = read_len(); if (len > MAX) return; memcpy(dst, src, len);` → a negative `len` passes the check and becomes huge as `size_t`
- Lengths read from the network/file (`ntohl`, `atoi`, a header field) and used without range checks
- Loop counters of a smaller type than the bound (`uint8_t i; i < n` with `n > 255` → infinite loop)

## CWE-190 · Unsafe example
```c
uint32_t n = ntohl(hdr->count);              /* attacker controlled */
struct item *v = malloc(n * sizeof(struct item));   /* n * 16 wraps to a small value */
for (uint32_t i = 0; i < n; i++)
    v[i] = read_item(sock);                  /* heap overflow */
```

```c
int len = atoi(argv[1]);
char buf[64];
if (len > 64) return 1;                      /* len = -1 passes */
memcpy(buf, src, len);                       /* -1 becomes SIZE_MAX */
```

## CWE-190 · Safe example
```c
uint32_t n = ntohl(hdr->count);
if (n == 0 || n > MAX_ITEMS || n > SIZE_MAX / sizeof(struct item)) return -1;
struct item *v = calloc(n, sizeof(struct item));   /* calloc checks the multiplication */
if (!v) return -1;
```

```c
long len = strtol(argv[1], NULL, 10);
if (len < 0 || len > (long)sizeof(buf)) return 1;   /* both bounds */
memcpy(buf, src, (size_t)len);
```

## CWE-190 · Detection rule
1. Find every line that **computes** a size, offset, index or count (`*`, `+`, `-`, `<<`).
2. Does any operand come from external input (argv, network field, file header, request)?
3. Is there a range check **before** the arithmetic that prevents wraparound (`n > SIZE_MAX / size`)?
4. Is a signed value checked only against an upper bound and then used as `size_t`? → CWE-190/195.
5. Is an unsigned subtraction possible with `a < b`? → CWE-191.
6. Wrapped value later used for allocation/copy/index → report CWE-190 (and CWE-787 for the resulting write).

## CWE-190 · False positives
- Both operands are compile-time constants or already range-checked small values.
- `calloc(n, size)` (does its own overflow check) followed by a NULL check.
- Languages with arbitrary-precision integers (Python `int`) do not wrap; but values passed to C APIs, `struct.pack`, numpy dtypes still can.

## CWE-190 · Zero-day hint
Integer bugs hide in "boring" parsing code: image dimensions, packet counts, TLV length fields, `offset + length <= total` checks (the addition itself can wrap, so the check passes). Always ask: "What if this number is 0, negative, or close to the maximum of its type?"

## CWE-190 · Remediation
- Validate ranges before arithmetic; use `calloc` or checked helpers (`__builtin_mul_overflow`, `SafeInt`).
- Use unsigned `size_t` consistently for sizes and reject negative input at parse time.
- Write checks in the non-overflowing form: `if (len > total - off)` instead of `if (off + len > total)` (after checking `off <= total`).
