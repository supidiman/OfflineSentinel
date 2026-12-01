# CWE-78: OS Command Injection

**Category:** Injection
**Typical severity:** Critical
**Related:** CWE-77, CWE-88 (argument injection), OWASP A03:2021 Injection
**Keywords:** os.system, os.popen, subprocess shell=True, commands.getoutput, system(), popen(), exec(), execl, ShellExecute, Runtime.exec, child_process.exec, execSync, shell_exec, passthru, backtick

## CWE-78 · Definition
The application runs external data as part of a shell command. The attacker appends their own command with metacharacters such as `;`, `&&`, `|`, `` ` ``, `$()` and executes it on the server with the application's privileges.

## CWE-78 · Symptoms
- **Python:** `os.system(...)`, `os.popen(...)`, `subprocess.*(..., shell=True)`, a command string built with f-string/`+`/`%`/`.format`
- **C/C++:** `system()`, `popen()`, `execl("/bin/sh", "sh", "-c", buf)`; `buf` built with `sprintf`/`strcat`
- **JavaScript (Node):** `child_process.exec`, `execSync`, command built from a template string
- **PHP:** `system`, `exec`, `shell_exec`, `passthru`, `popen`, backtick operator
- **Java:** `Runtime.getRuntime().exec("sh -c " + input)`

## CWE-78 · Unsafe example
```python
import os
from flask import request

@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system(f"ping -c 1 {host}")      # host = "8.8.8.8; rm -rf /"
```

```c
char cmd[256];
snprintf(cmd, sizeof(cmd), "ls %s", argv[1]);
system(cmd);                             /* argv[1] = "; cat /etc/shadow" */
```

## CWE-78 · Safe example
```python
import subprocess, ipaddress
host = request.args.get("host")
ipaddress.ip_address(host)               # raises ValueError if invalid
subprocess.run(["ping", "-c", "1", host], shell=False, check=True, timeout=5)
```

```c
/* never use a shell: execv with an argument array */
char *args[] = {"/bin/ls", "--", argv[1], NULL};
execv("/bin/ls", args);
```

## CWE-78 · Detection rule
1. Source: HTTP parameter, argv, environment variable, file content, socket data, database field.
2. Sink: one of the shell-executing functions above.
3. Is the command built as **a single string** and run **through a shell**?
4. Is there allowlist validation (e.g. only `[a-zA-Z0-9.-]`) or `shlex.quote` in between?
5. String + shell + no validation → CWE-78 (high confidence).

## CWE-78 · False positives
- The command is completely constant with no variable: `os.system("clear")` → not a vulnerability (but bad practice).
- An argument list with `shell=False` is used → not CWE-78, but if an argument starts with `-` it may be CWE-88.

## CWE-78 · Zero-day hint
Even if you do not recognize the function name, look for this: does a variable enter a command string through concatenation, and does that string go to `sh`, `cmd.exe`, `bash -c` or a wrapper meaning "run"? Follow wrapper functions (`run_cmd`, `exec_helper`, `shell()`) all the way in.

## CWE-78 · Remediation
- Do not use a shell; call with an argument array (`shell=False`, `execv`, `spawn` with `shell:false`).
- Validate input with an allowlist; if possible choose one of a fixed set of options instead of using the input.
- If you must, use `shlex.quote` and put `--` before the arguments.
