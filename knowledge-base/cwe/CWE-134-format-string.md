# CWE-134: Use of Externally-Controlled Format String

**Category:** Memory
**Typical severity:** Critical
**Related:** CWE-787, CWE-125, CWE-200
**Keywords:** printf, fprintf, sprintf, snprintf, vprintf, syslog, err, warn, NSLog, String.format, logger.info(user), %n, %x, %s

## CWE-134 · Definition
External data is used as the **format string** of a printf-style function. With `%x`/`%s` the attacker reads stack memory; with `%n` the attacker writes to memory and can take control of execution.

## CWE-134 · Symptoms
- `printf(input);`, `fprintf(fp, input);`, `syslog(LOG_INFO, input);`, `snprintf(buf, n, input);`
- A logging wrapper `void log_msg(char *m) { printf(m); }` called with user data (the format string is a parameter)
- Python: `user_template.format(**obj)` / `"..." % ` on attacker-supplied templates can leak attributes (`{obj.__class__.__init__.__globals__}`)

## CWE-134 · Unsafe example
```c
void log_msg(const char *m) {
    printf(m);                    /* m = "%x %x %x %n" */
}
int main(int argc, char **argv) {
    log_msg(argv[1]);
}
```

```python
fmt = request.args.get("fmt")
return fmt.format(user=current_user)   # fmt = "{user.__class__.__init__.__globals__}"
```

## CWE-134 · Safe example
```c
void log_msg(const char *m) {
    printf("%s", m);              /* constant format, data as argument */
}
```

```python
return "Hello {name}".format(name=current_user.name)
```

## CWE-134 · Detection rule
1. Find printf-family calls whose **first format argument** is not a string literal.
2. Trace that argument back: does it come from input (argv, network, file, request)? Follow wrapper functions.
3. Yes → CWE-134. A constant format with `%s` and data as a later argument is safe.

## CWE-134 · False positives
- The variable is a constant table entry chosen by the program (`fmt = FORMATS[level]`).
- `printf("%s", input)` is safe; `puts(input)` is safe.

## CWE-134 · Zero-day hint
In unfamiliar code, check **logging and error-reporting helpers**. They often pass their message parameter straight to `vprintf`/`syslog`, so every caller that logs user data becomes vulnerable.

## CWE-134 · Remediation
- Always use a constant format string: `printf("%s", s)`.
- Compile with `-Wformat -Wformat-security -Werror=format-security`.
- Never let users supply templates for `str.format`; use fixed templates.
