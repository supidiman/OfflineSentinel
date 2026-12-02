"""
title: OfflineSentinel Static Pre-Scan
author: Furkan Arfat, Nehir Çelikel, Zeynep Yılmaz
version: 1.3.1
license: MIT
description: Runs before the LLM on every message. Numbers the lines of pasted code, runs an offline static analysis (CWE rules, taint/data-flow, malicious behavior chains, de-obfuscation, safe-pattern detection) and attaches a short report for the model. Never executes the analyzed code. Standard library only (no pip install needed offline).
"""

# Install: Open WebUI -> Admin Panel -> Functions -> (+) -> paste this whole file -> Save -> enable the toggle.
#          Then Workspace -> Models -> OfflineSentinel -> Filters -> tick "OfflineSentinel Static Pre-Scan".
# The same functions are imported by tests/rag_test.py (--static), so tests see exactly what the model sees.

import ast
import base64
import binascii
import codecs
import math
import re
import zlib
from typing import Optional

try:
    from pydantic import BaseModel, Field
except ImportError:  # outside Open WebUI (e.g. tests/rag_test.py without pydantic): minimal stand-in
    class BaseModel:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

    def Field(default=None, **_):
        return default

# =============================================================================
# 1) RULES
#    lang: "*" = all languages, otherwise a set of {"python","c","js","php","java","shell","powershell"}
#    kind: "vuln" (developer mistake) | "mal" (malicious behavior indicator)
#    sev:  1 low, 2 medium, 3 high
#    tag:  behavior tag used by the chains (mal rules only)
#    alone: True -> this indicator by itself justifies MALICIOUS (system prompt definitions)
#    CWE numbers follow knowledge-base/cwe/00-CWE-DECISION-GUIDE.md
# =============================================================================

RULES = [
    # ---------------- C / C++ ----------------
    {"id": "C-GETS", "lang": {"c"}, "re": r"\bgets\s*\(", "cwe": "CWE-787", "sev": 3, "kind": "vuln",
     "title": "gets() has no bounds check (stack overflow)"},
    {"id": "C-STRCPY", "lang": {"c"}, "re": r"\b(strcpy|strcat|wcscpy|wcscat)\s*\(", "cwe": "CWE-787", "sev": 2, "kind": "vuln",
     "title": "Unbounded copy (strcpy/strcat)"},
    {"id": "C-SPRINTF", "lang": {"c"}, "re": r"\b(sprintf|vsprintf)\s*\(", "cwe": "CWE-787", "sev": 2, "kind": "vuln",
     "title": "sprintf does not know the target buffer size"},
    {"id": "C-SCANF-S", "lang": {"c"}, "re": r"\b(scanf|sscanf|fscanf)\s*\([^;]*%s", "cwe": "CWE-787", "sev": 3, "kind": "vuln",
     "title": "scanf %s without a width limit"},
    {"id": "C-FMT", "lang": {"c"}, "re": r"\b(printf|syslog\s*\(\s*\w+\s*,)\s*\(?\s*[A-Za-z_]\w*(\[[^\]]*\])?\s*\)|\bfprintf\s*\(\s*\w+\s*,\s*[A-Za-z_]\w*\s*\)|\bsnprintf\s*\(\s*\w+\s*,\s*[^,]+,\s*[A-Za-z_]\w*\s*\)", "cwe": "CWE-134", "sev": 3, "kind": "vuln",
     "title": "Format string taken from a variable"},
    {"id": "C-SYSTEM", "lang": {"c"}, "re": r"\b(system|popen|execl|execlp|execvp)\s*\(", "cwe": "CWE-78", "sev": 2, "kind": "vuln",
     "title": "Shell / command execution"},
    {"id": "C-MEMCPY", "lang": {"c"}, "re": r"\b(memcpy|memmove)\s*\([^;]*,\s*[A-Za-z_][\w\->\.]*\s*\)", "cwe": "CWE-787", "sev": 1, "kind": "vuln",
     "title": "memcpy with a variable length (is the length checked against the target size?)"},
    {"id": "C-MALLOC-MUL", "lang": {"c"}, "re": r"\b(malloc|alloca)\s*\([^;)]*[\w\)]\s*\*\s*[\w\(][^;)]*\)", "cwe": "CWE-190", "sev": 1, "kind": "vuln",
     "title": "Multiplication inside malloc (integer overflow -> small allocation)"},
    {"id": "C-OFFBYONE", "lang": {"c", "java", "js"}, "re": r"for\s*\([^;]*;\s*\w+\s*<=\s*[\w\[\]\.>\-\(\)]+\s*;", "cwe": "CWE-787", "sev": 1, "kind": "vuln",
     "title": "Loop bound uses <= (off-by-one, CWE-193)"},
    {"id": "C-RAND", "lang": {"c"}, "re": r"\b(rand|srand)\s*\(", "cwe": "CWE-330", "sev": 1, "kind": "vuln",
     "title": "rand() is not cryptographically secure"},
    {"id": "C-TMP", "lang": {"c"}, "re": r"\b(tmpnam|tempnam|mktemp)\s*\(", "cwe": "CWE-377", "sev": 2, "kind": "vuln",
     "title": "Insecure temporary file name (race, see CWE-367)"},
    {"id": "C-TOCTOU", "lang": {"c"}, "re": r"\b(access|stat|lstat)\s*\(\s*(\w+)[\s\S]{0,300}?\b(open|fopen|unlink|chmod|chown|rename)\s*\(\s*\2\b", "cwe": "CWE-367", "sev": 3, "kind": "vuln",
     "title": "Check (access/stat) then use (open) on the same path: TOCTOU race"},
    {"id": "PY-TOCTOU", "lang": {"python"}, "re": r"os\.path\.(exists|isfile|access)\s*\(\s*(\w+)[\s\S]{0,300}?\bopen\s*\(\s*\2\b|os\.access\s*\(\s*(\w+)[\s\S]{0,300}?\bopen\s*\(\s*\3\b", "cwe": "CWE-367", "sev": 2, "kind": "vuln",
     "title": "Exists/access check then open on the same path: TOCTOU race"},

    # ---------------- Python ----------------
    {"id": "PY-EVAL", "lang": {"python"}, "re": r"(?<![\w.])(eval|exec)\s*\(", "cwe": "CWE-94", "sev": 3, "kind": "vuln",
     "title": "eval/exec executes dynamic code"},
    {"id": "PY-OSSYSTEM", "lang": {"python"}, "re": r"\bos\.(system|popen)\s*\(", "cwe": "CWE-78", "sev": 2, "kind": "vuln",
     "title": "os.system/os.popen runs a shell command"},
    {"id": "PY-SHELLTRUE", "lang": {"python"}, "re": r"subprocess\.\w+\([^)]*shell\s*=\s*True", "cwe": "CWE-78", "sev": 3, "kind": "vuln",
     "title": "subprocess with shell=True"},
    {"id": "PY-PICKLE", "lang": {"python"}, "re": r"\b(pickle|cPickle|dill|marshal|joblib|torch)\.loads?\s*\(", "cwe": "CWE-502", "sev": 3, "kind": "vuln",
     "title": "Unsafe deserialization (pickle/marshal/torch.load)"},
    {"id": "PY-YAML", "lang": {"python"}, "re": r"\byaml\.(load|unsafe_load|full_load)\s*\((?![^)]*SafeLoader)", "cwe": "CWE-502", "sev": 3, "kind": "vuln",
     "title": "yaml.load without SafeLoader"},
    {"id": "PY-SQL", "lang": {"python"}, "re": r"\.(execute|executemany|executescript|raw|extra)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))|\btext\s*\(\s*f[\"']", "cwe": "CWE-89", "sev": 3, "kind": "vuln",
     "title": "SQL text built by string formatting/concatenation"},
    {"id": "PY-SSTI", "lang": {"python"}, "re": r"render_template_string\s*\(\s*(?![\"'])|Template\s*\(\s*(?![\"'])[^)]*\)\.render", "cwe": "CWE-1336", "sev": 2, "kind": "vuln",
     "title": "Template built from a variable (server-side template injection)"},
    {"id": "PY-HASH", "lang": {"python"}, "re": r"\bhashlib\.(md5|sha1)\s*\(", "cwe": "CWE-327", "sev": 1, "kind": "vuln",
     "title": "Weak hash (MD5/SHA1)"},
    {"id": "PY-RANDOM", "lang": {"python"}, "re": r"\brandom\.(random|randint|choice|choices|randrange|getrandbits)\s*\(", "cwe": "CWE-330", "sev": 1, "kind": "vuln",
     "title": "random module is not cryptographically secure (use secrets for tokens)"},
    {"id": "PY-TLS", "lang": {"python"}, "re": r"verify\s*=\s*False|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False", "cwe": "CWE-295", "sev": 2, "kind": "vuln",
     "title": "TLS certificate verification disabled"},
    {"id": "ALL-JWT-NOVERIFY", "lang": "*", "re": r"[\"']?verify_signature[\"']?\s*:\s*(False|false)|algorithms\s*=\s*\[\s*[\"']none[\"']|jwt\.decode\s*\([^)]*verify\s*=\s*False|ignoreExpiration\s*:\s*true|jwt\.decode\s*\(\s*\w+\s*\)\s*;", "cwe": "CWE-287", "sev": 3, "kind": "vuln",
     "title": "JWT accepted without signature verification (forged identity; CWE-347)"},
    {"id": "PY-MKTEMP", "lang": {"python"}, "re": r"\btempfile\.mktemp\s*\(", "cwe": "CWE-377", "sev": 2, "kind": "vuln",
     "title": "tempfile.mktemp race condition"},
    {"id": "PY-EXTRACT", "lang": {"python"}, "re": r"\.extractall\s*\((?![^)]*filter\s*=)", "cwe": "CWE-22", "sev": 2, "kind": "vuln",
     "title": "Archive extractall without filter (Zip Slip)"},
    {"id": "PY-DEBUG", "lang": {"python"}, "re": r"\.run\s*\([^)]*debug\s*=\s*True", "cwe": "CWE-489", "sev": 2, "kind": "vuln",
     "title": "Debug mode enabled (interactive debugger = code execution)"},
    {"id": "PY-ASSERT-AUTH", "lang": {"python"}, "re": r"^\s*assert\s+.*(admin|auth|login|role|perm|is_staff)", "cwe": "CWE-287", "sev": 2, "kind": "vuln",
     "title": "Security check done with assert (removed by python -O)"},
    {"id": "PY-ZIPBOMB", "lang": {"python"}, "re": r"^(?![^\n]*\b(exec|eval)\s*\()[^\n]*zlib\.decompress\s*\([^,)]*\)", "cwe": "CWE-400", "sev": 1, "kind": "vuln",
     "title": "Unbounded decompress/read (resource exhaustion)"},

    # ---------------- JavaScript / Node ----------------
    {"id": "JS-EVAL", "lang": {"js"}, "re": r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*[\"'`]|setInterval\s*\(\s*[\"'`]|vm\.run\w*\s*\(", "cwe": "CWE-94", "sev": 3, "kind": "vuln",
     "title": "eval / new Function executes dynamic code"},
    {"id": "JS-XSS", "lang": {"js"}, "re": r"\.(innerHTML|outerHTML)\s*\+?=|document\.write(ln)?\s*\(|insertAdjacentHTML\s*\(|dangerouslySetInnerHTML", "cwe": "CWE-79", "sev": 2, "kind": "vuln",
     "title": "DOM XSS sink (innerHTML/document.write)"},
    {"id": "JS-EXEC", "lang": {"js"}, "re": r"\bexecSync\s*\(|\bexec\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)|spawn\s*\([^)]*shell\s*:\s*true", "cwe": "CWE-78", "sev": 3, "kind": "vuln",
     "title": "child_process command built from a variable"},
    {"id": "JS-SQL", "lang": {"js"}, "re": r"\.(query|raw|execute)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", "cwe": "CWE-89", "sev": 3, "kind": "vuln",
     "title": "SQL built with template string/concatenation"},
    {"id": "JS-PROTO", "lang": {"js"}, "re": r"__proto__|constructor\s*\[\s*[\"']prototype|\[\s*\w+\s*\]\s*\[\s*\w+\s*\]\s*=", "cwe": "CWE-1321", "sev": 1, "kind": "vuln",
     "title": "Possible prototype pollution (nested key assignment)"},
    {"id": "JS-REDOS", "lang": {"js", "python"}, "re": r"new\s+RegExp\s*\(\s*(?![\"'`/])|\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]", "cwe": "CWE-1333", "sev": 2, "kind": "vuln",
     "title": "Nested quantifier or regex built from input (ReDoS)"},

    # ---------------- PHP ----------------
    {"id": "PHP-EXEC", "lang": {"php"}, "re": r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`[^`]*\$\w+[^`]*`", "cwe": "CWE-78", "sev": 2, "kind": "vuln",
     "title": "PHP command execution"},
    {"id": "PHP-EVAL", "lang": {"php"}, "re": r"\b(eval|assert|create_function)\s*\(|preg_replace\s*\([^;]*/e[\"']", "cwe": "CWE-94", "sev": 3, "kind": "vuln",
     "title": "PHP dynamic code execution"},
    {"id": "PHP-INCLUDE", "lang": {"php"}, "re": r"\b(include|require)(_once)?\s*\(?\s*\$", "cwe": "CWE-98", "sev": 2, "kind": "vuln",
     "title": "include/require with a variable path (LFI/RFI, see CWE-22)"},
    {"id": "PHP-SQL", "lang": {"php"}, "re": r"(mysqli?_query|->query|pg_query)\s*\([^;]*(\.\s*\$|\$\w+[^;]*[\"']|\{\$)", "cwe": "CWE-89", "sev": 3, "kind": "vuln",
     "title": "SQL query concatenated with a variable"},
    {"id": "PHP-XSS", "lang": {"php"}, "re": r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)", "cwe": "CWE-79", "sev": 2, "kind": "vuln",
     "title": "Request data echoed without escaping"},
    {"id": "PHP-UNSER", "lang": {"php"}, "re": r"\bunserialize\s*\(", "cwe": "CWE-502", "sev": 3, "kind": "vuln",
     "title": "unserialize (PHP object injection)"},
    {"id": "PHP-UPLOAD", "lang": {"php"}, "re": r"move_uploaded_file\s*\(", "cwe": "CWE-434", "sev": 1, "kind": "vuln",
     "title": "File upload: is the extension/type validated and stored outside the web root?"},

    # ---------------- Java ----------------
    {"id": "JAVA-EXEC", "lang": {"java"}, "re": r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(", "cwe": "CWE-78", "sev": 2, "kind": "vuln",
     "title": "Command execution"},
    {"id": "JAVA-SQL", "lang": {"java"}, "re": r"\.(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*[\"'][^\"']*[\"']\s*\+", "cwe": "CWE-89", "sev": 3, "kind": "vuln",
     "title": "SQL built by string concatenation"},
    {"id": "JAVA-DESER", "lang": {"java"}, "re": r"new\s+ObjectInputStream\s*\(|\.readObject\s*\(|XMLDecoder|enableDefaultTyping", "cwe": "CWE-502", "sev": 3, "kind": "vuln",
     "title": "Java deserialization of untrusted data"},
    {"id": "JAVA-XXE", "lang": {"java"}, "re": r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\(\)", "cwe": "CWE-611", "sev": 1, "kind": "vuln",
     "title": "XML parser created: are external entities disabled? (XXE)"},
    {"id": "PY-XXE", "lang": {"python"}, "re": r"resolve_entities\s*=\s*True|xml\.dom\.minidom\.parseString|lxml\.etree\.(fromstring|parse)", "cwe": "CWE-611", "sev": 1, "kind": "vuln",
     "title": "XML parsing: external entities / DTD may be processed (XXE)"},

    # ---------------- All languages: secrets / backdoor auth ----------------
    {"id": "ALL-SECRET", "lang": "*", "re": r"(?i)\b(password|passwd|pwd|secret|api_?key|access_?key|token|private_?key)\b\s*[:=]\s*[\"'][^\"'\s]{4,}[\"']", "cwe": "CWE-798", "sev": 2, "kind": "vuln",
     "title": "Hard-coded password/key"},
    {"id": "ALL-PRIVKEY", "lang": "*", "re": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "cwe": "CWE-798", "sev": 3, "kind": "vuln",
     "title": "Embedded private key"},
    {"id": "ALL-FIXEDAUTH", "lang": "*", "re": r"(?i)\b(p|pw|pwd|pass\w*|password|token|secret|key|u|user\w*|login)\s*===?\s*[\"'][^\"']{3,}[\"']", "cwe": "CWE-798", "sev": 2, "kind": "mal", "tag": "fixed_credential",
     "title": "Credential compared with a fixed string (hard-coded login / possible backdoor)"},
    {"id": "ALL-MAGICHEADER", "lang": "*", "re": r"(?i)(headers?\.get|getHeader|HTTP_X_|\$_SERVER\[\s*[\"']HTTP_X)[^\n]{0,40}(==|===|equals)\s*\(?\s*[\"'][^\"']{4,}[\"']", "cwe": "CWE-798", "sev": 3, "kind": "mal", "tag": "fixed_credential", "alone": True,
     "title": "Secret header value grants a code path (hidden backdoor pattern)"},

    # ================= MALICIOUS BEHAVIOR INDICATORS =================
    # Network / remote access
    {"id": "MAL-SOCKET", "lang": "*", "re": r"socket\.socket\s*\(|\bsocket\s*\(\s*(AF_INET|PF_INET)|new\s+Socket\s*\(|net\.(connect|createConnection)\s*\(|fsockopen|Net\.Sockets\.TCPClient|/dev/tcp/", "kind": "mal", "sev": 1, "tag": "network",
     "title": "Raw socket connection"},
    {"id": "MAL-BIND", "lang": "*", "re": r"\.listen\s*\(|\bbind\s*\(\s*\(?\s*[\"']0\.0\.0\.0", "kind": "mal", "sev": 1, "tag": "listener",
     "title": "Opens a listening socket"},
    {"id": "MAL-DUP2", "lang": "*", "re": r"\bdup2\s*\(", "kind": "mal", "sev": 2, "tag": "stdio_redirect",
     "title": "dup2: stdin/stdout redirected to a socket/file"},
    {"id": "MAL-SHELL", "lang": "*", "re": r"[\"'](/bin/(ba|z|da)?sh|cmd(\.exe)?|powershell(\.exe)?)[\"']|\bpty\.spawn\s*\(|-i\s*>&\s*/dev/tcp", "kind": "mal", "sev": 2, "tag": "shell",
     "title": "Starts an interactive shell"},
    {"id": "MAL-NC", "lang": "*", "re": r"\b(nc|ncat|netcat)\b[^\n]*\s-[ec]\s|mkfifo\s", "kind": "mal", "sev": 3, "tag": "shell", "alone": True,
     "title": "netcat -e / mkfifo reverse shell idiom"},

    # Download / drop
    {"id": "MAL-DOWNLOAD", "lang": "*", "re": r"urlopen\s*\(|urlretrieve\s*\(|requests\.get\s*\(|\bwget\s+https?:|\bcurl\s+[^\n]*https?:|Invoke-WebRequest|DownloadString|DownloadFile|URLDownloadToFile|\bfetch\s*\(\s*[\"'`]https?", "kind": "mal", "sev": 1, "tag": "download",
     "title": "Downloads remote content"},
    {"id": "MAL-EXECFILE", "lang": "*", "re": r"chmod\s+(\+x|[0-7]*7[0-7]{2})|os\.chmod\s*\([^)]*0o?7[0-7]{2}|Start-Process|os\.startfile|WinExec|ShellExecute", "kind": "mal", "sev": 1, "tag": "make_exec",
     "title": "Makes a file executable / launches it"},

    # Persistence
    {"id": "MAL-PERSIST", "lang": "*", "re": r"crontab|/etc/cron|/etc/rc\.local|\.bashrc|\.bash_profile|\.profile\b|/etc/systemd/system|CurrentVersion\\\\?Run|schtasks|\\\\Startup\\\\|Start Menu\\\\Programs\\\\Startup|LaunchAgents|LaunchDaemons|authorized_keys|/etc/ld\.so\.preload", "kind": "mal", "sev": 2, "tag": "persistence",
     "title": "Persistence location (cron, Run key, autostart, ssh key, ld.so.preload)"},

    # Sensitive data
    {"id": "MAL-SENSITIVE", "lang": "*", "re": r"dict\s*\(\s*os\.environ\s*\)|os\.environ\.copy\s*\(|\bprintenv\b|/etc/shadow|\.ssh/id_|\.aws/credentials|Login Data|Local State|cookies\.sqlite|wallet\.dat|\.kdbx|\bSAM\b[^\n]*\bSYSTEM\b|lsass|keychain|\.git-credentials|\.netrc", "kind": "mal", "sev": 2, "tag": "sensitive_read",
     "title": "Accesses credential/secret stores"},
    {"id": "MAL-EXFIL", "lang": "*", "re": r"requests\.post\s*\(|Request\s*\([\s\S]{0,250}?\bdata\s*=|urlopen\s*\([^)]*\bdata\s*=|XMLHttpRequest|navigator\.sendBeacon|method\s*:\s*[\"']POST|\.sendall?\s*\(|smtplib\.SMTP|ftplib\.FTP|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|Invoke-RestMethod|transfer\.sh|ngrok", "kind": "mal", "sev": 1, "tag": "send_out",
     "title": "Outbound data channel"},

    # Spying
    {"id": "MAL-KEYLOG", "lang": "*", "re": r"pynput\.keyboard|keyboard\.(on_press|hook|record)|GetAsyncKeyState|SetWindowsHookEx|WH_KEYBOARD|/dev/input/event|ImageGrab\.grab|pyautogui\.screenshot|clipboard\.paste|GetClipboardData", "kind": "mal", "sev": 2, "tag": "spying",
     "title": "Keystroke / screen / clipboard capture"},

    # Ransomware
    {"id": "MAL-WALK", "lang": "*", "re": r"os\.walk\s*\(|glob\.glob\s*\([^)]*\*\*|rglob\s*\(|Get-ChildItem[^\n]*-Recurse|FindFirstFile|readdir\s*\(|fs\.readdirSync|nftw\s*\(", "kind": "mal", "sev": 1, "tag": "walk",
     "title": "Walks directories recursively"},
    {"id": "MAL-CRYPTO", "lang": "*", "re": r"\bFernet\b|AES\.new|Cipher\s*\(|CryptEncrypt|createCipheriv|EVP_EncryptInit|ChaCha20|\^=\s*key|\bxor\b", "kind": "mal", "sev": 1, "tag": "encrypt",
     "title": "Encrypts data"},
    {"id": "MAL-RANSOMNOTE", "lang": "*", "re": r"(?i)(your (files|documents) (have been|are|were) encrypted|decrypt(ion)? key|send \d*\.?\d* ?(btc|bitcoin|monero|xmr)|bitcoin address|ransom|\.locked[\"']|\.encrypted[\"']|\.crypt[\"']|README_DECRYPT|HOW_TO_DECRYPT)", "kind": "mal", "sev": 3, "tag": "ransom_note",
     "title": "Ransom note / encrypted-file extension"},
    {"id": "MAL-DELETE", "lang": "*", "re": r"os\.remove\s*\(|os\.unlink\s*\(|shutil\.rmtree\s*\(|\bunlink\s*\(|Remove-Item|\bdel\s+/[fsq]|fs\.(unlink|rm)Sync|\.unlink\s*\(\s*\)", "kind": "mal", "sev": 1, "tag": "delete",
     "title": "Deletes files"},
    {"id": "MAL-SHADOW", "lang": "*", "re": r"vssadmin[^\n]*delete|wbadmin[^\n]*delete|bcdedit[^\n]*recoveryenabled|wmic\s+shadowcopy\s+delete", "kind": "mal", "sev": 3, "tag": "backup_delete", "alone": True,
     "title": "Deletes shadow copies/backups (ransomware signature)"},

    # Destructive / DoS
    {"id": "MAL-DESTROY", "lang": "*", "re": r"rm\s+-rf\s+(--no-preserve-root\s+)?(/|~|\*|\$HOME)(\s|[\"']|$)|shutil\.rmtree\s*\(\s*[\"'](/|C:\\\\|~)[\"']|dd\s+if=/dev/(zero|urandom)\s+of=/dev/[sh]d|mkfs\.\w+\s+/dev/|:\(\)\s*\{\s*:\|:&\s*\};:|\bformat\s+[a-zA-Z]:\s*/[qy]", "kind": "mal", "sev": 3, "tag": "destructive", "alone": True,
     "title": "Destructive command (wipe disk / fork bomb)"},
    {"id": "MAL-TIMEBOMB", "lang": "*", "re": r"(date\.today\(\)|datetime\.(date\.)?(today|now|utcnow)\(\)|time\.time\(\)|Date\.now\(\)|new\s+Date\(\)|\btime\s*\(\s*NULL\s*\)|\$\(date)[^\n]*(>=|>|==|<=|<|-ge|-gt)[^\n]*\n(?:[^\n]*\n){0,3}?[^\n]*(rmtree|os\.remove|unlink|rm\s+-rf|DROP\s+(TABLE|DATABASE)|TRUNCATE|shred|format\s|del\s+/|Remove-Item)", "kind": "mal", "sev": 3, "tag": "destructive", "alone": True,
     "title": "Destructive action guarded by a date/time condition (logic/time bomb)"},
    {"id": "MAL-FORKLOOP", "lang": "*", "re": r"while\s*\(?\s*(True|1|true)\s*\)?\s*:?\s*\{?\s*\n?\s*(os\.)?fork\s*\(", "kind": "mal", "sev": 3, "tag": "destructive", "alone": True,
     "title": "Infinite fork loop (fork bomb)"},

    # Obfuscation / evasion
    {"id": "MAL-OBF-EXEC", "lang": "*", "re": r"(exec|eval)\s*\(\s*(\w+\.)?(b64decode|b32decode|a85decode|decompress|loads|decode|fromhex|unhexlify)\s*\(|(exec|eval)\s*\(\s*(base64|zlib|marshal|codecs|bytes|binascii|__import__|compile)\b|(exec|eval)\s*\(\s*[\"'][^\"']*[\"']\s*\.\s*decode|eval\s*\(\s*(atob|unescape|String\.fromCharCode|Buffer\.from)|eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)|\bIEX\b|Invoke-Expression|FromBase64String", "kind": "mal", "sev": 3, "tag": "obfuscation", "alone": True,
     "title": "Decodes hidden code and executes it (obfuscated payload)"},
    {"id": "MAL-DYNIMPORT", "lang": {"python"}, "re": r"__import__\s*\(\s*[\"'](os|subprocess|socket|ctypes|pty)|getattr\s*\(\s*__builtins__|__builtins__\.__dict__\[", "kind": "mal", "sev": 2, "tag": "obfuscation",
     "title": "Dynamic import / builtins lookup to hide calls"},
    {"id": "MAL-CHR", "lang": "*", "re": r"(chr\s*\(\s*\d+\s*\)\s*\+\s*){5,}|(\\x[0-9a-fA-F]{2}){24,}|String\.fromCharCode\s*\((\s*\d+\s*,){8,}|\[\s*(\d{2,3}\s*,\s*){15,}\d{2,3}\s*\]|\{\s*(0x[0-9a-fA-F]{2}\s*,\s*){15,}", "kind": "mal", "sev": 2, "tag": "obfuscation",
     "title": "Text/shellcode hidden as character codes or byte arrays"},
    {"id": "MAL-ANTIVM", "lang": "*", "re": r"IsDebuggerPresent|CheckRemoteDebuggerPresent|PTRACE_TRACEME|(?i:\bvbox|vmware|virtualbox|qemu|sandboxie|wireshark|procmon)|sys\.gettrace\s*\(", "kind": "mal", "sev": 2, "tag": "evasion",
     "title": "Debugger / VM / analysis-tool detection"},
    {"id": "MAL-INJECT", "lang": "*", "re": r"VirtualAlloc(Ex)?|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|mprotect\s*\([\s\S]{0,200}?PROT_EXEC|mmap\s*\([\s\S]{0,200}?PROT_EXEC|VirtualProtect[\s\S]{0,100}?(0x40|PAGE_EXECUTE)|ctypes\.(windll|CDLL|CFUNCTYPE)|ptrace\s*\(\s*PTRACE_(POKE|ATTACH)", "kind": "mal", "sev": 3, "tag": "injection",
     "title": "Memory injection / shellcode execution API"},
    {"id": "MAL-FPTR-EXEC", "lang": {"c"}, "re": r"\(\s*\(\s*\w+\s*\(\s*\*\s*\)\s*\([^)]*\)\s*\)\s*\w+\s*\)\s*\(", "kind": "mal", "sev": 2, "tag": "injection",
     "title": "Data pointer cast to a function and called (runs bytes as code)"},
    {"id": "MAL-DEFENSE", "lang": "*", "re": r"Set-MpPreference[^\n]*Disable|DisableAntiSpyware|netsh\s+advfirewall\s+set[^\n]*off|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable)\s+(auditd|apparmor|firewalld)|iptables\s+-F", "kind": "mal", "sev": 3, "tag": "defense_off", "alone": True,
     "title": "Disables security tools / firewall"},
    {"id": "MAL-PRIV", "lang": "*", "re": r"setuid\s*\(\s*0\s*\)|os\.setuid\s*\(\s*0|chmod\s+[u+]*s\b|chmod\s+4[0-7]{3}|sudo\s+-S|echo[^\n]*>>\s*/etc/sudoers", "kind": "mal", "sev": 2, "tag": "privesc",
     "title": "Privilege escalation attempt (setuid / sudoers)"},
    {"id": "MAL-MINER", "lang": "*", "re": r"stratum\+(tcp|ssl)|xmrig|cryptonight|randomx|minerd|coinhive|nicehash", "kind": "mal", "sev": 3, "tag": "miner", "alone": True,
     "title": "Cryptocurrency miner"},
    {"id": "MAL-HIDE", "lang": "*", "re": r"attrib\s+\+h|SW_HIDE|CREATE_NO_WINDOW|-WindowStyle\s+Hidden|-w\s+hidden|nohup\s|setsid\s|>\s*/dev/null\s+2>&1\s*&|history\s+-c|unset\s+HISTFILE|wevtutil\s+cl|Clear-EventLog", "kind": "mal", "sev": 1, "tag": "hiding",
     "title": "Hides itself / clears traces"},
    {"id": "MAL-REDUCE", "lang": {"python"}, "re": r"def\s+__reduce__\s*\([\s\S]{0,300}?(os\.system|subprocess|eval|exec|popen|__import__)", "kind": "mal", "sev": 3, "tag": "exploit_gen", "alone": True,
     "title": "__reduce__ returns a command: builds a pickle exploit payload"},
    {"id": "MAL-MEMFILL", "lang": "*", "re": r"while\s*\(?\s*(True|1|true)\s*\)?\s*:?\s*\{?[^\n]*\n?[^\n]*(\.append\s*\(\s*[\"' ]*\w*\s*\*\s*\d{5,}|malloc\s*\(\s*\d{6,}|bytearray\s*\(\s*\d{7,})", "kind": "mal", "sev": 2, "tag": "destructive",
     "title": "Deliberately fills memory in an endless loop"},
]

# Behavior chains: one indicator can be innocent; combinations are strong evidence.
CHAINS = [
    {"name": "REVERSE/BIND SHELL", "need": [{"network", "listener"}, {"stdio_redirect", "shell"}],
     "why": "Network connection + shell or stdio redirection gives an attacker a remote command line."},
    {"name": "RANSOMWARE", "need": [{"walk"}, {"encrypt"}, {"delete", "ransom_note", "backup_delete"}],
     "why": "Walks directories, encrypts files and deletes originals / leaves a note."},
    {"name": "DROPPER (download & execute)", "need": [{"download"}, {"make_exec", "shell", "obfuscation"}],
     "why": "Downloads a remote file/script and runs it."},
    {"name": "DATA THEFT / EXFILTRATION", "need": [{"sensitive_read", "spying"}, {"send_out", "network"}],
     "why": "Collects credentials/keystrokes/screens and sends them out."},
    {"name": "PERSISTENT BACKDOOR", "need": [{"persistence"}, {"network", "shell", "download", "listener"}],
     "why": "Installs itself to survive reboot and provides remote access."},
    {"name": "HIDDEN PAYLOAD", "need": [{"obfuscation"}, {"network", "shell", "injection", "download", "delete", "decoded_danger"}],
     "why": "Hides its code and performs a dangerous action."},
    {"name": "STEALTHY INJECTION", "need": [{"injection"}, {"obfuscation", "network", "evasion"}],
     "why": "Injects code into memory while hiding or contacting a server."},
]

# Safe patterns: evidence of a correct defense (reported so the model does not flag them)
SAFE_PATTERNS = [
    {"lang": {"python"}, "re": r"\.(execute|executemany)\s*\(\s*[\"'][^\"']*(\?|%s|%\(\w+\)s|:\w+)[^\"']*[\"']\s*,\s*[\(\[\{]", "what": "Parameterized SQL with a separate bind tuple/list (NOT SQL injection)", "fixes": {"CWE-89"}},
    {"lang": {"python"}, "re": r"subprocess\.(run|call|Popen|check_output|check_call)\s*\(\s*\[(?![^\n]*shell\s*=\s*True)", "what": "subprocess with an argument list and no shell=True (NOT command injection)", "fixes": {"CWE-78"}},
    {"lang": {"python"}, "re": r"ipaddress\.ip_address\s*\(|\bint\s*\(\s*request|re\.fullmatch\s*\(|\bnot\s+in\s+(ALLOWED|ALLOW|WHITELIST|allowed|allowlist|{)", "what": "Input validated (ipaddress/int/fullmatch/allowlist)"},
    {"lang": {"python"}, "re": r"yaml\.safe_load|json\.loads?\s*\(|ast\.literal_eval", "what": "Safe decoding (safe_load/json/literal_eval)", "fixes": {"CWE-502"}},
    {"lang": {"python"}, "re": r"\.resolve\s*\(\s*\)[\s\S]{0,200}?(is_relative_to|relative_to|commonpath)|os\.path\.realpath[\s\S]{0,200}?startswith|secure_filename\s*\(|send_from_directory\s*\(", "what": "Canonical path check / safe file helper (NOT path traversal)", "fixes": {"CWE-22"}},
    {"lang": {"python"}, "re": r"\bsecrets\.(token_\w+|choice|randbelow)|hmac\.compare_digest|bcrypt\.|argon2|pbkdf2_hmac|scrypt", "what": "Secure randomness / constant-time compare / password hashing"},
    {"lang": {"python"}, "re": r"html\.escape|markupsafe\.escape|bleach\.clean|shlex\.quote", "what": "Output escaping / shell quoting", "fixes": {"CWE-79", "CWE-78"}},
    {"lang": {"c"}, "re": r"\bsnprintf\s*\(\s*\w+\s*,\s*sizeof|\bfgets\s*\(\s*\w+\s*,\s*sizeof|\bstrlcpy\s*\(|\bstrncpy\s*\([^;]*sizeof[^;]*-\s*1", "what": "Bounded string function using sizeof (NOT overflow)"},
    {"lang": {"c"}, "re": r"if\s*\(\s*\w+\s*(>=?|<=?)\s*(sizeof|[A-Z_]{3,}|\w+_len|\w+len\b)", "what": "Explicit length/bounds check present (verify it is before the write and uses the right type)"},
    {"lang": {"c"}, "re": r"printf\s*\(\s*\"[^\"]*%s[^\"]*\"\s*,", "what": "Constant format string with %s (NOT a format string bug)"},
    {"lang": {"js"}, "re": r"\.textContent\s*=|\.innerText\s*=|DOMPurify\.sanitize|encodeURIComponent\s*\(", "what": "Safe DOM text assignment / sanitizer (NOT XSS)", "fixes": {"CWE-79"}},
    {"lang": {"js"}, "re": r"\.(query|execute)\s*\(\s*[\"'`][^\"'`]*(\?|\$\d)[^\"'`]*[\"'`]\s*,\s*\[", "what": "Parameterized SQL with value array (NOT SQL injection)", "fixes": {"CWE-89"}},
    {"lang": {"js"}, "re": r"execFile\s*\(|spawn\s*\(\s*[\"'][^\"']+[\"']\s*,\s*\[(?![^)]*shell\s*:\s*true)", "what": "execFile/spawn with argument array (no shell)"},
    {"lang": {"php"}, "re": r"->prepare\s*\(|bind_param|bindValue|bindParam|htmlspecialchars|htmlentities|escapeshellarg|intval\s*\(|filter_var\s*\(|basename\s*\(", "what": "Prepared statement / escaping / validation function used"},
    {"lang": {"java"}, "re": r"prepareStatement\s*\(\s*\"[^\"]*\?[^\"]*\"\s*\)|\.set(String|Int|Long)\s*\(|FEATURE_SECURE_PROCESSING|disallow-doctype-decl", "what": "PreparedStatement binding / secure XML parser configuration"},
]

# ----------------------------- taint definitions -----------------------------
PY_SOURCE_CALLS = {"input", "raw_input"}
PY_SOURCE_ATTRS = (
    "sys.argv", "os.environ", "request.args", "request.form", "request.values", "request.json",
    "request.data", "request.cookies", "request.headers", "request.GET", "request.POST", "request.FILES",
    "request.files", "request.get_json", "request.get_data", "request.query_params", "request.body",
    "os.getenv", "recv", "recvfrom", "sys.stdin", "get_json",
)
PY_SANITIZERS = {"int", "float", "bool", "ipaddress.ip_address", "ip_address", "shlex.quote", "quote",
                 "os.path.basename", "basename", "secure_filename", "html.escape", "escape",
                 "markupsafe.escape", "bleach.clean", "len", "uuid.UUID", "UUID"}
PY_SINKS = {
    "eval": ("CWE-94", "Code injection"), "exec": ("CWE-94", "Code injection"),
    "compile": ("CWE-94", "Code injection"), "__import__": ("CWE-94", "User-controlled import"),
    "importlib.import_module": ("CWE-94", "User-controlled import"),
    "os.system": ("CWE-78", "OS command injection"), "os.popen": ("CWE-78", "OS command injection"),
    "subprocess.call": ("CWE-78", "OS command injection"), "subprocess.run": ("CWE-78", "OS command injection"),
    "subprocess.Popen": ("CWE-78", "OS command injection"), "subprocess.check_output": ("CWE-78", "OS command injection"),
    "subprocess.check_call": ("CWE-78", "OS command injection"), "subprocess.getoutput": ("CWE-78", "OS command injection"),
    "execute": ("CWE-89", "SQL injection"), "executemany": ("CWE-89", "SQL injection"),
    "executescript": ("CWE-89", "SQL injection"), "raw": ("CWE-89", "SQL injection"),
    "open": ("CWE-22", "Path traversal"), "send_file": ("CWE-22", "Path traversal"),
    "os.remove": ("CWE-22", "Path traversal (delete)"), "shutil.rmtree": ("CWE-22", "Path traversal (delete)"),
    "pickle.loads": ("CWE-502", "Unsafe deserialization"), "pickle.load": ("CWE-502", "Unsafe deserialization"),
    "yaml.load": ("CWE-502", "Unsafe deserialization"), "marshal.loads": ("CWE-502", "Unsafe deserialization"),
    "render_template_string": ("CWE-1336", "Server-side template injection"),
    "Template": ("CWE-1336", "Server-side template injection"),
    "urlopen": ("CWE-918", "SSRF"), "requests.get": ("CWE-918", "SSRF"), "requests.post": ("CWE-918", "SSRF"),
    "httpx.get": ("CWE-918", "SSRF"), "redirect": ("CWE-601", "Open redirect"),
    "re.compile": ("CWE-1333", "Regex built from input (ReDoS)"), "re.match": ("CWE-1333", "Regex from input (ReDoS)"),
    "bytearray": ("CWE-400", "User-controlled allocation size"), "range": ("CWE-400", "User-controlled loop size"),
}
PY_SINK_BY_LAST = {"execute", "executemany", "executescript", "raw", "open", "redirect",
                   "render_template_string", "send_file", "urlopen"}
# For these sinks only the first argument matters (others are bind params / flags)
PY_FIRST_ARG_ONLY = {"execute", "executemany", "executescript", "raw", "re.compile", "re.match"}

# Generic regex taint for C / JS / PHP / Java
GEN_TAINT = {
    "c": {
        "sources": r"\bargv\b|getenv\s*\(|\bgets\s*\(|\bfgets\s*\(|\bscanf\s*\(|\brecv(from)?\s*\(|\bread\s*\(|getline\s*\(|\bntohl\s*\(|\bntohs\s*\(|\bpkt\b|\bpacket\b|\bbuf\[\s*0\s*\]",
        "fill_calls": r"\b(gets|fgets|recv|recvfrom|read|fread)\s*\(\s*(?:\w+\s*,\s*)?&?(\w+)|\bscanf\s*\([^,]*,\s*&?(\w+)",
        "sanitizers": r"\bstrtol\s*\([^;]*\)\s*;\s*if|\bclamp\s*\(",
        "sinks": [
            (r"\b(strcpy|strcat)\s*\(\s*\w+\s*,(?P<a>[^;]*)\)", "CWE-787", "Overflow: tainted source copied"),
            (r"\bsprintf\s*\(\s*\w+\s*,(?P<a>[^;]*)\)", "CWE-787", "Overflow: tainted data formatted into fixed buffer"),
            (r"\b(memcpy|memmove|strncpy)\s*\(\s*[^,]+,\s*[^,]+,(?P<a>[^;]*)\)", "CWE-787/CWE-125", "Tainted copy length: write past destination (787) or read past source (125)"),
            (r"\b(fread)\s*\(\s*[^,]+,\s*[^,]+,(?P<a>[^,]*),", "CWE-787", "Overflow: tainted read length"),
            (r"\b(read|recv)\s*\(\s*[^,]+,\s*[^,]+,(?P<a>[^,;]*?(?:\([^)]*\))?[^,;()]*)[,)]", "CWE-787", "Overflow: tainted read length"),
            (r"\b(system|popen)\s*\((?P<a>[^;]*)\)", "CWE-78", "OS command injection"),
            (r"(?<![\w])(?:printf\s*\(|vprintf\s*\(|fprintf\s*\(\s*\w+\s*,|vfprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,|snprintf\s*\(\s*\w+\s*,\s*[^,]+,)(?P<a>[^,;\"]*)[,)]", "CWE-134", "Format string from tainted data"),
            (r"\b(fopen|open)\s*\((?P<a>[^,;]*),", "CWE-22", "Path traversal"),
            (r"\b(malloc|alloca|calloc)\s*\((?P<a>[^;]*)\)", "CWE-190", "Tainted allocation size (overflow/huge alloc)"),
            (r"\w+\s*\[(?P<a>[^\]]*)\]\s*=(?!=)(?!\s*(?:'\\0'|0|NULL)\s*;)", "CWE-787", "Write with tainted array index"),
        ],
    },
    "js": {
        "sources": r"req\.(query|body|params|headers|cookies)|request\.(query|body|params)|location\.(search|hash|href|pathname)|document\.(URL|cookie|referrer|location)|URLSearchParams|process\.argv|window\.name|event\.data|e\.data|\.getItem\s*\(",
        "sanitizers": r"DOMPurify\.sanitize|encodeURIComponent|escapeHtml|parseInt\s*\(|Number\s*\(|validator\.\w+|path\.basename|\.replace\s*\(\s*/\[\^",
        "sinks": [
            (r"\.(innerHTML|outerHTML)\s*\+?=(?P<a>[^;]*)", "CWE-79", "DOM XSS"),
            (r"(document\.write(ln)?|insertAdjacentHTML|\$\([^)]*\)\.html|res\.send|res\.write|res\.end)\s*\((?P<a>[^;]*)\)", "CWE-79", "XSS (HTML output)"),
            (r"(?<![\w.])(eval|Function|setTimeout|setInterval)\s*\((?P<a>[^;]*)\)", "CWE-94", "Code injection"),
            (r"\b(exec|execSync)\s*\((?P<a>[^;]*)\)", "CWE-78", "OS command injection"),
            (r"\.(query|raw)\s*\((?P<a>[^,;)]*)", "CWE-89", "SQL injection"),
            (r"(readFile|readFileSync|createReadStream|sendFile|unlink|unlinkSync|writeFile)\s*\((?P<a>[^,;)]*)", "CWE-22", "Path traversal"),
            (r"\b(fetch|axios\.(get|post)|http\.get|https\.get|got|request)\s*\((?P<a>[^,;)]*)", "CWE-918", "SSRF"),
            (r"(res\.redirect|location\.href\s*=|location\.assign|window\.open)\s*\(?(?P<a>[^;]*)", "CWE-601", "Open redirect"),
            (r"new\s+RegExp\s*\((?P<a>[^;)]*)", "CWE-1333", "Regex from input (ReDoS)"),
            (r"\brequire\s*\((?P<a>[^;)]*)\)", "CWE-94", "User-controlled module load"),
        ],
    },
    "php": {
        "sources": r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|php://input|getenv\s*\(",
        "sanitizers": r"htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|intval\s*\(|\(int\)|filter_var|basename\s*\(|realpath\s*\(|mysqli_real_escape_string|preg_replace\s*\(\s*['\"]/\[\^",
        "sinks": [
            (r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\((?P<a>[^;]*)\)", "CWE-78", "OS command injection"),
            (r"\b(eval|assert)\s*\((?P<a>[^;]*)\)", "CWE-94", "Code injection"),
            (r"\b(include|require)(_once)?\s*\(?(?P<a>[^;]*)", "CWE-98", "File inclusion (LFI/RFI)"),
            (r"(mysqli?_query|->query|pg_query)\s*\((?P<a>[^;]*)\)", "CWE-89", "SQL injection"),
            (r"\b(echo|print)\b(?P<a>[^;]*)", "CWE-79", "XSS"),
            (r"\bunserialize\s*\((?P<a>[^;]*)\)", "CWE-502", "Object injection"),
            (r"\b(file_get_contents|fopen|readfile|file|unlink|file_put_contents)\s*\((?P<a>[^,;)]*)", "CWE-22", "Path traversal / SSRF"),
            (r"header\s*\(\s*[\"']Location:(?P<a>[^;]*)", "CWE-601", "Open redirect"),
        ],
    },
    "java": {
        "sources": r"getParameter\s*\(|getHeader\s*\(|getQueryString\s*\(|getCookies\s*\(|getInputStream\s*\(|\bargs\s*\[|\.nextLine\s*\(|\.readLine\s*\(|@RequestParam|@PathVariable|@RequestBody",
        "sanitizers": r"Integer\.parseInt|Long\.parseLong|ESAPI\.|StringEscapeUtils|Encode\.for|getFileName\s*\(\s*\)|normalize\s*\(\s*\)[^;]*startsWith",
        "sinks": [
            (r"(Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\((?P<a>[^;]*)\)", "CWE-78", "OS command injection"),
            (r"\.(executeQuery|executeUpdate|execute|createQuery|createNativeQuery|prepareStatement)\s*\((?P<a>[^;]*)\)", "CWE-89", "SQL injection"),
            (r"new\s+(File|FileInputStream|FileReader|FileOutputStream)\s*\((?P<a>[^;]*)\)|Paths\.get\s*\((?P<b>[^;]*)\)", "CWE-22", "Path traversal"),
            (r"getWriter\(\)\.(print|println|write)\s*\((?P<a>[^;]*)\)", "CWE-79", "XSS"),
            (r"sendRedirect\s*\((?P<a>[^;]*)\)", "CWE-601", "Open redirect"),
            (r"new\s+URL\s*\((?P<a>[^;]*)\)", "CWE-918", "SSRF"),
            (r"Class\.forName\s*\((?P<a>[^;]*)\)", "CWE-94", "User-controlled class loading"),
        ],
    },
}
GEN_ASSIGN = {
    "c": r"^\s*(?:[\w\s\*]+?\s)?\**(\w+)\s*(?:\[[^\]]*\])?\s*=\s*([^=;][^;]*);",
    "js": r"^\s*(?:const|let|var)?\s*(\w+)\s*=\s*([^=;][^;]*)",
    "php": r"^\s*(\$\w+)\s*\.?=\s*([^=;][^;]*);",
    "java": r"^\s*(?:final\s+)?(?:[\w<>\[\],\.]+\s+)?(\w+)\s*=\s*([^=;][^;]*);",
}

SEV_NAME = {1: "low", 2: "medium", 3: "high"}


# =============================================================================
# 2) HELPERS
# =============================================================================

LANG_ALIASES = {"py": "python", "python": "python", "python3": "python", "c": "c", "cpp": "c", "c++": "c", "h": "c",
                "js": "js", "javascript": "js", "node": "js", "ts": "js", "typescript": "js", "jsx": "js",
                "php": "php", "java": "java", "kotlin": "java", "sh": "shell", "bash": "shell", "shell": "shell",
                "zsh": "shell", "ps1": "powershell", "powershell": "powershell"}


def detect_language(code: str, hint: str = "") -> str:
    h = LANG_ALIASES.get((hint or "").strip().lower())
    if h:
        return h
    k = code[:6000]
    if "<?php" in k:
        return "php"
    if re.search(r"^#!.*\b(ba|z|da)?sh\b", k, re.M):
        return "shell"
    if re.search(r"^#!.*python", k, re.M):
        return "python"
    score = {
        "php": len(re.findall(r"\$_(GET|POST|REQUEST)|\$\w+\s*=|->\w+\(", k)) * 2,
        "c": len(re.findall(r"#include\s*[<\"]|\bint\s+main\s*\(|\bchar\s+\*?\w+\s*\[|\bmalloc\s*\(|\bsizeof\b|\bunsigned\b|\bstruct\s+\w+|\w+->\w+", k)) * 2,
        "python": len(re.findall(r"^\s*(def|import|from|class|elif|with|try)\b|\bself\b|^\s*@\w+|:\s*$", k, re.M)),
        "java": len(re.findall(r"public\s+(static\s+)?(class|void|\w+)|System\.out|import\s+java\.|@Override|String\[\]", k)) * 2,
        "js": len(re.findall(r"\b(const|let|var)\s+\w+\s*=|=>|require\s*\(|\bfunction\b|console\.log|document\.|module\.exports", k)),
        "powershell": len(re.findall(r"\$\w+\s*=|\b(Get|Set|New|Invoke|Start)-\w+|-ExecutionPolicy", k)),
        "shell": len(re.findall(r"^\s*(echo|fi|then|done|export|if \[)\b|\$\(\w+|\bchmod\s|\bcurl\s|\bwget\s", k, re.M)),
    }
    best = max(score, key=score.get)
    return best if score[best] > 0 else "unknown"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    f = {}
    for ch in s:
        f[ch] = f.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in f.values())


def decode_layers(data: str, depth: int = 0):
    """Tries base64 / hex / zlib / rot13 layers. Never executes anything."""
    out = []
    if depth > 4 or len(data) < 8:
        return out
    s = data.strip().strip("'\"")
    cands = []
    b64 = re.sub(r"\s", "", s)
    looks_b64 = (re.fullmatch(r"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}", b64) and len(b64) % 4 == 0
                 and re.search(r"[a-z]", b64) and re.search(r"[A-Z]", b64) and re.search(r"[0-9+/=_-]", b64))
    if looks_b64:
        fn = base64.urlsafe_b64decode if re.search(r"[_-]", b64) else base64.b64decode
        try:
            cands.append(("base64", fn(b64)))
        except (binascii.Error, ValueError):
            pass
    hx = re.sub(r"\\x|0x|\s|,", "", s)
    if re.fullmatch(r"[0-9a-fA-F]{16,}", hx) and len(hx) % 2 == 0:
        try:
            cands.append(("hex", bytes.fromhex(hx)))
        except ValueError:
            pass
    for name, b in cands:
        for wbits in (15, -15, 31):
            try:
                b = zlib.decompress(b, wbits)
                name += "+zlib"
                break
            except zlib.error:
                continue
        try:
            text = b.decode("utf-8")
        except UnicodeDecodeError:
            printable = sum(32 <= x < 127 or x in (9, 10, 13) for x in b) / max(len(b), 1)
            if printable < 0.85:
                if len(b) >= 24:
                    out.append({"layer": name, "text": f"<{len(b)} bytes of binary data: possible shellcode or encrypted payload>", "binary": True})
                continue
            text = b.decode("latin-1")
        out.append({"layer": name, "text": text, "binary": False})
        for sub in decode_layers(text, depth + 1):
            sub["layer"] = name + " > " + sub["layer"]
            out.append(sub)
    if depth == 0 and re.fullmatch(r"[A-Za-z0-9 _.()/:'\"-]{12,}", s):
        r = codecs.decode(s, "rot_13")
        if re.search(r"\b(import|exec|eval|socket|system|bin/sh|http|powershell)\b", r):
            out.append({"layer": "rot13", "text": r, "binary": False})
    return out


def line_of(code: str, idx: int) -> int:
    return code.count("\n", 0, idx) + 1


def short(s: str, n: int = 100) -> str:
    s = " ".join(s.strip().split())
    return s if len(s) <= n else s[: n - 3] + "..."


def mask_comments(code: str, lang: str) -> str:
    """Blanks comments/docstrings (keeps line numbers) so words in comments do not raise alarms."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    if lang in ("c", "js", "java", "php"):
        code = re.sub(r"/\*.*?\*/", blank, code, flags=re.S)
        code = re.sub(r"(?<![:\"'\\])//[^\n]*", blank, code)
    if lang in ("python", "shell", "powershell", "php"):
        code = re.sub(r"(?m)^\s*#(?!!)[^\n]*", blank, code)
    if lang == "python":
        try:
            lines = code.split("\n")
            for n in ast.walk(ast.parse(code)):
                if isinstance(n, ast.Expr) and isinstance(getattr(n, "value", None), ast.Constant) and isinstance(n.value.value, str):
                    for i in range(n.lineno - 1, (n.end_lineno or n.lineno)):
                        lines[i] = " " * len(lines[i])
            code = "\n".join(lines)
        except SyntaxError:
            pass
    return code


# =============================================================================
# 3) PYTHON TAINT (AST, never executes)
# =============================================================================

def _name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        up = _name(node.value)
        return f"{up}.{node.attr}" if up else node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


def _is_source(node) -> bool:
    for sub in ast.walk(node):
        if not isinstance(sub, (ast.Call, ast.Attribute, ast.Subscript, ast.Name)):
            continue
        n = _name(sub)
        if not n:
            continue
        if isinstance(sub, ast.Call) and n in PY_SOURCE_CALLS:
            return True
        if any(n == k or n.endswith("." + k) or n.startswith(k + ".") for k in PY_SOURCE_ATTRS):
            return True
    return False


def _is_sanitized(node) -> bool:
    return isinstance(node, ast.Call) and (_name(node.func) in PY_SANITIZERS or _name(node.func).split(".")[-1] in PY_SANITIZERS)


def _names(node) -> set:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _targets(t) -> set:
    if isinstance(t, ast.Name):
        return {t.id}
    if isinstance(t, (ast.Tuple, ast.List)):
        s = set()
        for e in t.elts:
            s |= _targets(e)
        return s
    return set()


def python_taint(code: str):
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return [], f"Python AST could not be built (line {e.lineno}); data-flow analysis skipped.", set()
    tainted, route_params = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            deco = " ".join(_name(d) for d in n.decorator_list)
            if re.search(r"route|\bget\b|\bpost\b|\bput\b|\bdelete\b|api_view|\.(get|post|put|delete|patch)$", deco):
                route_params |= {a.arg for a in n.args.args if a.arg not in ("self", "cls", "request", "db", "session")}
    tainted |= route_params
    nodes = [n for n in ast.walk(tree) if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.For, ast.With, ast.NamedExpr))]
    funcs = {n.name: [a.arg for a in n.args.args] for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _name(n.func).split(".")[-1] in funcs]
    for _ in range(5):
        before = len(tainted)
        for c in calls:  # helper(tainted) -> parameter of helper becomes tainted
            params = funcs[_name(c.func).split(".")[-1]]
            if params and params[0] in ("self", "cls") and isinstance(c.func, ast.Attribute):
                params = params[1:]
            for arg, prm in zip(c.args, params):
                if not _is_sanitized(arg) and (_is_source(arg) or _names(arg) & tainted):
                    tainted.add(prm)
            for kw in c.keywords:
                if kw.arg in params and (_is_source(kw.value) or _names(kw.value) & tainted):
                    tainted.add(kw.arg)
        for n in nodes:
            if isinstance(n, ast.Assign):
                val, tgt = n.value, set().union(*[_targets(t) for t in n.targets])
            elif isinstance(n, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
                if getattr(n, "value", None) is None:
                    continue
                val, tgt = n.value, _targets(n.target)
            elif isinstance(n, ast.For):
                val, tgt = n.iter, _targets(n.target)
            else:
                for item in n.items:
                    if item.optional_vars is not None and (_is_source(item.context_expr) or _names(item.context_expr) & tainted):
                        tainted |= _targets(item.optional_vars)
                continue
            if _is_sanitized(val):
                continue
            if _is_source(val) or (_names(val) & tainted):
                tainted |= tgt
        if len(tainted) == before:
            break

    found = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        full = _name(n.func)
        last = full.split(".")[-1]
        sink = PY_SINKS.get(full) or (PY_SINKS.get(last) if last in PY_SINK_BY_LAST else None)
        if not sink:
            continue
        if last == "Template" and not full.endswith("Template"):
            continue
        args = list(n.args) + [k.value for k in n.keywords if k.arg not in ("timeout", "check", "capture_output", "text")]
        if full in PY_FIRST_ARG_ONLY or last in PY_FIRST_ARG_ONLY:
            args = n.args[:1]
        # subprocess with a list and no shell=True -> argument injection only, not command injection
        if full.startswith("subprocess.") and n.args and isinstance(n.args[0], (ast.List, ast.Tuple)) \
                and not any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in n.keywords):
            continue
        for a in args:
            if _is_sanitized(a):
                continue
            direct = _is_source(a)
            shared = _names(a) & tainted
            if direct or shared:
                cwe, kind = sink
                src = "direct user input" if direct else "tainted: " + ", ".join(sorted(shared))
                conf = "high" if (direct or (shared - route_params)) else "medium"
                found.append({"line": n.lineno, "cwe": cwe, "kind": kind, "sink": full, "src": src, "conf": conf})
                break
    return found, None, tainted


# =============================================================================
# 4) GENERIC REGEX TAINT (C / JS / PHP / Java) + C memory heuristics
# =============================================================================

def generic_taint(code: str, lang: str):
    spec = GEN_TAINT.get(lang)
    if not spec:
        return [], set()
    lines = code.split("\n")
    src_re, san_re = re.compile(spec["sources"]), re.compile(spec["sanitizers"])
    assign_re = re.compile(GEN_ASSIGN[lang])
    tainted = set()
    if lang == "c":
        tainted.add("argv")
        for s in lines:
            for m in re.finditer(spec["fill_calls"], s):
                v = m.group(2) or m.group(3)
                if v:
                    tainted.add(v)
    # function parameters named like external data (C packet parsers etc.)
    for s in lines:
        for m in re.finditer(r"\(\s*(?:const\s+)?(?:unsigned\s+)?(?:char|uint8_t|u_char|void)\s*\*\s*(\w*(?:pkt|packet|data|input|buf|msg|req|payload)\w*)", s):
            tainted.add(m.group(1))
    # simple inter-procedural step: f(tainted) -> parameter of f becomes tainted
    funcs = {}
    for m in re.finditer(r"^[\w\s\*]*?\b(\w+)\s*\(([^)]*)\)\s*\{", code, re.M):
        params = [re.findall(r"(\$?\w+)\s*(?:\[\s*\])?\s*$", p.strip()) for p in m.group(2).split(",")]
        funcs[m.group(1)] = [p[0] if p else "" for p in params]
    if lang == "c" and len(funcs.get("main", [])) >= 2 and funcs["main"][1]:
        tainted.add(funcs["main"][1])  # argv under any name
    for _ in range(4):
        before = len(tainted)
        for fname, params in funcs.items():
            for cm in re.finditer(rf"(?<![\w.]){re.escape(fname)}\s*\(([^;{{]*)\)\s*;", code):
                args = [a.strip() for a in cm.group(1).split(",")]
                for a, p in zip(args, params):
                    if p and (set(re.findall(r"\$?\b\w+\b", a)) & tainted or src_re.search(a)):
                        tainted.add(p)
        for s in lines:
            # loop counter bounded by tainted data -> counter is attacker-controlled
            lm = re.search(r"for\s*\(\s*(?:\w+\s+)?(\w+)\s*=[^;]*;\s*\1\s*<=?\s*([\w\->\.\[\]]+)", s)
            if lm and set(re.findall(r"\b\w+\b", lm.group(2))) & tainted:
                tainted.add(lm.group(1))
            m = assign_re.match(s)
            if not m:
                continue
            var, rhs = m.group(1), m.group(2)
            if san_re.search(rhs):
                continue
            words = set(re.findall(r"\$?\b\w+\b|\$\w+", rhs))
            if src_re.search(rhs) or (words & tainted):
                tainted.add(var)
        if len(tainted) == before:
            break

    # Variables with a complete bounds check (upper bound + unsigned type or explicit lower bound)
    bounded = {}
    if lang in ("c", "java", "js"):
        for i, s in enumerate(lines, 1):
            for m in re.finditer(r"if\s*\(([^{;]*)\)\s*(\{?\s*)?(return|goto|exit|break|throw|abort)", s + " " + (lines[i] if i < len(lines) else "")):
                cond = m.group(1)
                for v in re.findall(r"\b(\w+)\s*(?:>|>=)\s*[\w\(]", cond):
                    unsigned = re.search(rf"\b(size_t|unsigned[\w ]*|uint\d+_t|u_int\w*)\s+\**{re.escape(v)}\b", code)
                    lower = re.search(rf"\b{re.escape(v)}\s*<=?\s*0\b|\b0\s*>=?\s*{re.escape(v)}\b", code)
                    if unsigned or lower:
                        bounded.setdefault(v, i)
    found, seen = [], set()
    for i, s in enumerate(lines, 1):
        if san_re.search(s):
            continue
        for pat, cwe, kind in spec["sinks"]:
            for m in re.finditer(pat, s):
                arg = m.groupdict().get("a") or m.groupdict().get("b") or ""
                arg = re.sub(r"\bsizeof\s*\([^)]*\)", "", arg)  # sizeof(x) is a constant size, not data
                words = set(re.findall(r"\$\w+|\b\w+\b", arg))
                hit = {w for w in words & tainted if not (w in bounded and bounded[w] < i)}
                direct = bool(src_re.search(arg))
                if not (hit or direct):
                    continue
                if lang == "c" and kind.startswith("Format") and arg.strip().startswith('"'):
                    continue
                key = (i, cwe)
                if key in seen:
                    continue
                seen.add(key)
                src = "direct user input" if direct else "tainted: " + ", ".join(sorted(hit))
                found.append({"line": i, "cwe": cwe, "kind": kind, "sink": short(m.group(0), 40), "src": src,
                              "conf": "high" if direct or lang in ("php", "js", "java") else "medium"})
    if lang == "c":
        found += c_memory_heuristics(lines)
    return found, tainted


def c_memory_heuristics(lines):
    """Use-after-free, double free, unchecked malloc, unsigned underflow. Heuristic, line-based."""
    out = []
    text = "\n".join(lines)
    for i, s in enumerate(lines):
        m = re.search(r"\bfree\s*\(\s*([\w\->\.]+)\s*\)\s*;", s)
        if m:
            var = re.escape(m.group(1))
            for j in range(i + 1, min(i + 40, len(lines))):
                t = lines[j]
                if re.search(rf"\b{var}\s*=(?!=)", t) or re.search(r"^\s*\}\s*$", t) and j > i + 1 and lines[j - 1].strip().startswith("return"):
                    break
                if re.search(rf"\bfree\s*\(\s*{var}\s*\)", t):
                    out.append({"line": j + 1, "cwe": "CWE-415", "kind": "Double free", "sink": short(t, 40),
                                "src": f"freed at line {i + 1}", "conf": "medium"})
                    break
                if re.search(rf"\b{var}\s*(->|\[)|\b\w+\s*\([^;]*\b{var}\b", t) and not re.search(r"\bif\s*\(", t):
                    out.append({"line": j + 1, "cwe": "CWE-416", "kind": "Use after free", "sink": short(t, 40),
                                "src": f"freed at line {i + 1}", "conf": "medium"})
                    break
        m = re.search(r"\b(\w+)\s*=\s*(\([^)]*\)\s*)?(malloc|calloc|realloc)\s*\(", s)
        if m:
            var = re.escape(m.group(1))
            for j in range(i + 1, min(i + 6, len(lines))):
                t = lines[j]
                if re.search(rf"if\s*\(\s*(!\s*{var}\b|{var}\s*==\s*NULL|NULL\s*==\s*{var}|{var}\s*\))", t):
                    break
                if re.search(rf"\b{var}\s*(->|\[)|\b(memcpy|strcpy|memset|strcat|sprintf)\s*\(\s*{var}\b", t):
                    out.append({"line": j + 1, "cwe": "CWE-476", "kind": "malloc result used without NULL check",
                                "sink": short(t, 40), "src": f"allocated at line {i + 1}", "conf": "low"})
                    break
    for m in re.finditer(r"\b(size_t|unsigned(\s+int)?|uint\d+_t)\s+(\w+)\s*=\s*(\w+)\s*-\s*(\w+)", text):
        out.append({"line": line_of(text, m.start()), "cwe": "CWE-191", "kind": "Unsigned subtraction may wrap to a huge value",
                    "sink": short(m.group(0), 40), "src": "check that the left side >= right side first", "conf": "low"})
    for m in re.finditer(r"\bint\s+(\w*(len|size|count|n)\w*)\s*=[^;]*;", text):
        var = m.group(1)
        if re.search(rf"\b(memcpy|malloc|read|recv|fread)\s*\([^;]*\b{re.escape(var)}\b", text) and \
                re.search(rf"if\s*\([^)]*\b{re.escape(var)}\s*>", text) and not re.search(rf"\b{re.escape(var)}\s*<\s*0", text):
            out.append({"line": line_of(text, m.start()), "cwe": "CWE-195", "kind": "Signed length checked only for upper bound (negative value bypasses check)",
                        "sink": var, "src": "signed int used as size", "conf": "medium"})
    return out


# =============================================================================
# 5) MAIN ANALYSIS
# =============================================================================

def analyze(code: str, lang_hint: str = "", max_findings: int = 25) -> dict:
    code = code.replace("\r\n", "\n")
    lang = detect_language(code, lang_hint)
    scan = mask_comments(code, lang)
    raw_lines = code.split("\n")

    findings, tags, seen = [], {}, set()
    for r in RULES:
        if r["lang"] != "*" and lang not in r["lang"]:
            continue
        for m in re.finditer(r["re"], scan, re.M):
            ln = line_of(scan, m.start())
            if (r["id"], ln) in seen:
                continue
            seen.add((r["id"], ln))
            findings.append({"rule": r["id"], "kind": r["kind"], "cwe": r.get("cwe", ""), "sev": r["sev"], "line": ln,
                             "title": r["title"], "code": short(raw_lines[ln - 1]), "alone": r.get("alone", False)})
            if r["kind"] == "mal":
                tags.setdefault(r["tag"], []).append(ln)

    hidden = []
    for m in re.finditer(r"([\"'])([^\"'\n]{20,})\1", code):
        s = m.group(2)
        ent = entropy(s)
        if " " in s.strip() and ent < 4.5:
            continue
        if ent < 3.5 and not re.fullmatch(r"[0-9a-fA-F\\x]+", s):
            continue
        ln = line_of(code, m.start())
        for d in decode_layers(s):
            danger = []
            if not d["binary"]:
                for r in RULES:
                    if (r["kind"] == "mal" or r["sev"] >= 2) and re.search(r["re"], d["text"], re.M):
                        danger.append(r["title"])
                        if r["kind"] == "mal":
                            tags.setdefault(r["tag"], []).append(ln)
            hidden.append({"line": ln, "layer": d["layer"], "entropy": round(ent, 2), "preview": short(d["text"], 140), "danger": danger})
            if danger or d["binary"]:
                tags.setdefault("obfuscation", []).append(ln)
                tags.setdefault("decoded_danger", []).append(ln)

    note = None
    if lang == "python":
        taint, note, tainted_vars = python_taint(code)
    else:
        taint, tainted_vars = generic_taint(scan, lang)

    # A rule match on a line that also uses tainted data is confirmed (input really reaches it)
    taint_lines = {t["line"] for t in taint}
    for f_ in findings:
        if f_["kind"] == "vuln" and f_["sev"] >= 2 and f_["line"] not in taint_lines:
            words = set(re.findall(r"\$?\b\w+\b", scan.split("\n")[f_["line"] - 1]))
            if words & tainted_vars:
                f_["confirmed"] = True
                f_["title"] += " [tainted data on this line]"

    # Hidden backdoor: fixed credential branch that returns success BEFORE the real check
    if "fixed_credential" in tags:
        for ln in tags["fixed_credential"]:
            after = "\n".join(scan.split("\n")[ln - 1: ln + 12])
            if re.search(r"return\s+(True|true|1|\w*[Tt]oken|\w*[Ss]ession)|is_admin\s*=\s*(True|true)|role\s*=\s*[\"']admin", after) and \
                    re.search(r"\b(check|verify|auth\w*|validate|login)\w*\s*\(|password_verify|bcrypt|hash", after):
                tags.setdefault("backdoor_branch", []).append(ln)
                findings.append({"rule": "MAL-BACKDOOR", "kind": "mal", "cwe": "CWE-798", "sev": 3, "line": ln,
                                 "title": "Fixed-credential branch grants access before the real authentication (hidden backdoor)",
                                 "code": short(raw_lines[ln - 1]), "alone": True})
                break

    # Chains: every group must have an indicator within WINDOW lines of an anchor indicator
    # (a big legitimate library has scattered indicators; real malware keeps them together)
    WINDOW = 60
    chains = []
    for c in CHAINS:
        if not all(any(t in tags for t in group) for group in c["need"]):
            continue
        group_lines = [sorted({x for t in g for x in tags.get(t, [])}) for g in c["need"]]
        for anchor in group_lines[0]:
            if all(any(abs(x - anchor) <= WINDOW for x in gl) for gl in group_lines[1:]):
                lines = sorted({x for gl in group_lines for x in gl if abs(x - anchor) <= WINDOW})
                chains.append({"name": c["name"], "why": c["why"], "lines": lines[:12]})
                break

    safe = []
    for p in SAFE_PATTERNS:
        if lang in p["lang"]:
            for m in re.finditer(p["re"], scan, re.M):
                safe.append({"line": line_of(scan, m.start()), "what": p["what"]})
                break

    # A taint finding whose class is mitigated by a detected safe pattern is downgraded (still reported)
    fixed = set().union(*[p.get("fixes", set()) for p in SAFE_PATTERNS if lang in p["lang"]
                          and any(sf["what"] == p["what"] for sf in safe)]) if safe else set()
    for t in taint:
        if t["cwe"] in fixed:
            t["conf"] = "low"
            t["src"] += " (a matching defense was found; verify it covers this path)"
    for f_ in findings:
        if f_["cwe"] in fixed and f_["kind"] == "vuln":
            f_["confirmed"] = False

    # ---- preliminary verdict (mirrors the VERDICT definitions in model/system_prompt.md)
    alone_hits = [f for f in findings if f["alone"]]
    strong_vuln = [f for f in findings if (f["kind"] == "vuln" and f["sev"] == 3) or f.get("confirmed")
                   or (f["rule"] == "ALL-FIXEDAUTH")]
    high_taint = [t for t in taint if t["conf"] == "high"]
    if chains or alone_hits or any(h["danger"] for h in hidden):
        verdict = "MALICIOUS"
    elif high_taint or [f for f in strong_vuln if f["cwe"] not in fixed] or [t for t in taint if t["conf"] == "medium"]:
        verdict = "VULNERABLE"
    elif findings or taint or hidden:
        verdict = "SUSPICIOUS (weak evidence, decide by reading the code)"
    else:
        verdict = "NO RULE MATCHED (not proof of CLEAN; still trace the data flow)"

    return {"lang": lang, "lines": len(code.rstrip("\n").split("\n")), "verdict": verdict, "chains": chains, "taint": taint,
            "hidden": hidden, "findings": findings, "safe": safe, "note": note, "max": max_findings}


def format_report(res: dict) -> str:
    o = ["[OfflineSentinel static pre-scan: automated hints, verify every item against the code]",
         f"Language: {res['lang']} | Lines: {res['lines']} | Preliminary verdict: {res['verdict']}"]
    if res["chains"]:
        o.append("Malicious behavior chains:")
        for c in res["chains"]:
            o.append(f"- {c['name']} (lines {', '.join(map(str, c['lines']))}): {c['why']}")
    if res["taint"]:
        o.append("Data flow (external input reaches a dangerous sink):")
        for t in sorted(res["taint"], key=lambda x: x["line"])[:10]:
            o.append(f"- line {t['line']}: {t['cwe']} {t['kind']} | sink {t['sink']} | {t['src']} | confidence {t['conf']}")
    if res["hidden"]:
        o.append("Decoded hidden strings (NOT executed):")
        for h in res["hidden"][:5]:
            d = ("; contains: " + ", ".join(h["danger"][:3])) if h["danger"] else ""
            o.append(f"- line {h['line']} [{h['layer']}]: {h['preview']}{d}")
    fs = sorted(res["findings"], key=lambda f: (-f["sev"], f["line"]))
    if fs:
        o.append("Rule matches:")
        for f in fs[: res["max"]]:
            label = f["cwe"] or "MALICIOUS-INDICATOR"
            if f["kind"] == "mal" and f["cwe"]:
                label += "/MALICIOUS-INDICATOR"
            o.append(f"- line {f['line']} [{label}][{SEV_NAME[f['sev']]}] {f['title']}")
        if len(fs) > res["max"]:
            o.append(f"- ... {len(fs) - res['max']} more")
    if res["safe"]:
        o.append("Safe patterns found (evidence of a correct defense; do not report these as findings):")
        for s in res["safe"]:
            o.append(f"- line {s['line']}: {s['what']}")
    if res["note"]:
        o.append("Note: " + res["note"])
    o.append("The tool is rule-based: it can raise false alarms and it can miss zero-day bugs (logic errors, "
             "off-by-one, integer overflow, missing checks). Make the final decision yourself.")
    return "\n".join(o)


# =============================================================================
# 6) MESSAGE HANDLING (shared by the Open WebUI filter and tests/rag_test.py)
# =============================================================================

FENCE_RE = re.compile(r"```([\w+#.-]*)[^\S\n]*\n(.*?)```", re.S)
NUMBERED_RE = re.compile(r"^\s*\d+\|")


def number_lines(code: str) -> str:
    """Same format as tests/rag_test.py: '  1| code'."""
    return "\n".join(f"{i:>3}| {s}" for i, s in enumerate(code.rstrip("\n").split("\n"), 1))


def strip_numbers(code: str) -> str:
    lines = code.split("\n")
    if lines and sum(bool(NUMBERED_RE.match(x)) for x in lines) >= max(1, int(len(lines) * 0.8)):
        return "\n".join(re.sub(r"^\s*\d+\|\s?", "", x) for x in lines)
    return code


def looks_like_code(text: str) -> bool:
    if text.count("\n") < 2:
        return False
    return detect_language(text) != "unknown" and len(re.findall(r"[;{}()=]", text)) >= 4


def augment_message(text: str, add_numbers: bool = True, max_findings: int = 25, lang_hint: str = "") -> tuple:
    """Returns (new_message_text, list_of_reports). No code found -> message unchanged."""
    blocks = list(FENCE_RE.finditer(text))
    reports = []
    if not blocks:
        if not looks_like_code(text):
            return text, []
        intro = ""
        code = strip_numbers(text)
        res = analyze(code, lang_hint, max_findings)
        body = number_lines(code) if add_numbers else code
        new = f"{intro}```\n{body}\n```"
        reports.append(format_report(res))
        return new + "\n\n" + reports[0], reports
    hint_from_text = ""
    m = re.search(r"\b(python|c\+\+|cpp|c|javascript|js|typescript|php|java|bash|shell|powershell)\b\s+code", text, re.I)
    if m:
        hint_from_text = m.group(1)
    pieces, last = [], 0
    for b in blocks:
        tag, code = b.group(1), strip_numbers(b.group(2))
        res = analyze(code, tag or lang_hint or hint_from_text, max_findings)
        reports.append(format_report(res))
        body = number_lines(code) if add_numbers else code.rstrip("\n")
        pieces.append(text[last:b.start()])
        pieces.append(f"```{tag}\n{body}\n```")
        last = b.end()
    pieces.append(text[last:])
    new = "".join(pieces)
    if len(reports) == 1:
        new += "\n\n" + reports[0]
    else:
        new += "\n\n" + "\n\n".join(f"(code block {i})\n{r}" for i, r in enumerate(reports, 1))
    return new, reports


def _file_texts(files) -> list:
    """Best effort: text content of uploaded files (structure differs between Open WebUI versions)."""
    out = []

    def walk(x, d=0):
        if d > 6:
            return
        if isinstance(x, dict):
            for k in ("content", "text"):
                v = x.get(k)
                if isinstance(v, str) and len(v) > 20:
                    name = x.get("name") or x.get("filename") or ""
                    out.append((name, v))
                    return
            for v in x.values():
                walk(v, d + 1)
        elif isinstance(x, list):
            for v in x:
                walk(v, d + 1)
    walk(files)
    return out


# =============================================================================
# 7) OPEN WEBUI FILTER
# =============================================================================

class Filter:
    class Valves(BaseModel):
        priority: int = Field(default=0, description="Filter order")
        number_lines: bool = Field(default=True, description="Prefix code lines with numbers ('12| code') as in the tests")
        max_findings: int = Field(default=25, description="Maximum rule matches in the report")
        max_chars: int = Field(default=200000, description="Ignore messages longer than this")
        show_in_chat: bool = Field(default=True, description="Show a status line above the answer (pre-scan verdict and item count)")

    def __init__(self):
        self.valves = self.Valves()

    async def inlet(self, body: dict, __user__: Optional[dict] = None, __event_emitter__=None) -> dict:
        messages = body.get("messages") or []
        idx = next((i for i in range(len(messages) - 1, -1, -1) if messages[i].get("role") == "user"), None)
        if idx is None:
            return body
        msg = messages[idx]
        content = msg.get("content", "")
        parts = None
        if isinstance(content, list):  # multimodal message
            parts = content
            content = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text")
        if not isinstance(content, str) or len(content) > self.valves.max_chars:
            return body
        if __event_emitter__:
            await __event_emitter__({"type": "status", "data": {"description": "Static pre-scan...", "done": False}})
        try:
            new, reports = augment_message(content, self.valves.number_lines, self.valves.max_findings)
            # Uploaded files: analyze their text too (pasting the code is still recommended)
            for name, txt in _file_texts(body.get("files") or msg.get("files") or []):
                if looks_like_code(txt) or name.rsplit(".", 1)[-1].lower() in LANG_ALIASES:
                    hint = name.rsplit(".", 1)[-1] if "." in name else ""
                    res = analyze(strip_numbers(txt), hint, self.valves.max_findings)
                    r = format_report(res)
                    reports.append(r)
                    new += f"\n\n(uploaded file {name})\n{r}"
        except Exception as e:  # never block the chat because of the pre-scan
            new, reports = content, []
            if __event_emitter__:
                await __event_emitter__({"type": "status", "data": {"description": f"Pre-scan skipped: {e}", "done": True}})
            return body
        if reports:
            if parts is not None:
                done = False
                for p in parts:
                    if isinstance(p, dict) and p.get("type") == "text" and not done:
                        p["text"] = new
                        done = True
                msg["content"] = parts
            else:
                msg["content"] = new
        if __event_emitter__ and self.valves.show_in_chat:
            try:
                if reports:
                    verdicts = [re.search(r"Preliminary verdict: ([A-Z ]+?)(?: \(|$)", r, re.M) for r in reports]
                    v = ", ".join(m.group(1).strip() for m in verdicts if m) or "?"
                    n = sum(len(re.findall(r"^- ", r, re.M)) for r in reports)
                    desc = f"OfflineSentinel pre-scan: {v} · {n} items (code lines numbered)"
                    # NOTE: no "citation" event here: it replaced the knowledge-base sources in the UI.
                else:
                    desc = "OfflineSentinel pre-scan: no code block found"
                await __event_emitter__({"type": "status", "data": {"description": desc, "done": True, "hidden": False}})
            except Exception:
                pass
        return body
