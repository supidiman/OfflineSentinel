# CWE-22: Path Traversal

**Category:** File system
**Typical severity:** High
**Related:** CWE-23, CWE-36, CWE-59 (symlink), CWE-73, OWASP A01:2021 Broken Access Control
**Keywords:** open(), os.path.join, send_file, send_from_directory, fopen, ifstream, readFile, createReadStream, res.sendFile, file_get_contents, include, require, FileInputStream, zipfile extract, tarfile extractall

## CWE-22 · Definition
A file name or path from the user is passed to a file system operation without validation. With `../` sequences or absolute paths, files outside the folder the application allows are read, written or deleted.

## CWE-22 · Symptoms
- `open(BASE + user_input)`, `os.path.join(BASE, user_input)` with no check afterwards
- `os.path.join("/data", "/etc/passwd")` → if the second argument is absolute, the first is IGNORED
- Archive extraction: `tarfile.extractall()`, `zipfile.extractall()` ("Zip Slip": `../../x` names inside the archive)
- PHP `include($_GET['page'])` → local file inclusion (LFI)
- Blacklist filters: `user_input.replace("../", "")` → bypassed with `....//`

## CWE-22 · Unsafe example
```python
@app.route("/download")
def download():
    name = request.args.get("file")
    return open(os.path.join("/var/app/uploads", name), "rb").read()
    # file = "../../../etc/passwd"
```

```python
import tarfile
tarfile.open(uploaded).extractall("/tmp/out")   # archive contains ../../home/u/.bashrc
```

## CWE-22 · Safe example
```python
from pathlib import Path
BASE = Path("/var/app/uploads").resolve()

def safe_path(name: str) -> Path:
    target = (BASE / name).resolve()
    if not target.is_relative_to(BASE):          # Python 3.9+
        raise PermissionError("path escapes the base directory")
    return target
```

```python
# Python 3.12+: tarfile filter
tarfile.open(uploaded).extractall("/tmp/out", filter="data")
```

## CWE-22 · Detection rule
1. Source: any external input containing a file name/path (parameter, name inside an archive, header).
2. Sink: a function that opens/reads/writes/deletes/includes a file.
3. Is the path compared with the base directory **after canonicalization** (`realpath`, `resolve`, `getCanonicalPath`)?
4. If only the text `..` is searched for/removed → insufficient, treat as vulnerable.
5. No canonical comparison → CWE-22.

## CWE-22 · False positives
- The file name is chosen from a fixed dictionary/ID (`FILES[id]`) → safe.
- If only the file name is taken with `os.path.basename(user_input)` and appended to a fixed directory, the risk drops considerably.

## CWE-22 · Zero-day hint
The **order** of the check matters: if the check happens first and resolution (decoding, normalization, following symlinks) happens afterwards, the check can be bypassed. If URL decoding, Unicode normalization or `\` → `/` conversion comes AFTER the check, there is a vulnerability.

## CWE-22 · Remediation
- Canonicalize the path with `resolve()/realpath()`, then verify it is under the base directory.
- If possible, let the user pass an ID instead of a file name.
- When extracting archives, validate the target path of every member separately.
