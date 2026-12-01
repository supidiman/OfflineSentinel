"""Prefixes every '## ' heading with the document's label.

Open WebUI splits documents into chunks at '## ' headings, so a chunk such as '## Symptoms'
did not show the CWE number and the model invented one. This script turns every heading into
'## CWE-79 · Symptoms'. Running it again is safe (already tagged headings are left alone).

The label is the part of the document's first '# ' heading before the ':' character:
    '# CWE-89: SQL Injection'               → 'CWE-89'
    '# CWE Decision Guide: Dangerous ...'   → 'CWE Decision Guide'
    '# Reverse Shell: ...'                  → 'Reverse Shell'   (for malware/ documents)

    python -I tag_headings.py              # cwe/ folder
    python -I tag_headings.py cwe malware  # several folders
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
folders = sys.argv[1:] or ["cwe"]

for name in folders:
    folder = ROOT / name
    if not folder.is_dir():
        print(f"{name}/: folder not found, skipped")
        continue
    for f in sorted(folder.glob("*.md")):
        text = f.read_text(encoding="utf-8")
        h1 = re.search(r"^# (.+)$", text, re.M)
        if not h1:
            print(f"{name}/{f.name}: no '# ' heading, skipped")
            continue
        label = h1.group(1).split(":")[0].strip()
        new = re.sub(r"^## (?!" + re.escape(label) + r" · )", f"## {label} · ", text, flags=re.M)
        if new != text:
            f.write_text(new, encoding="utf-8", newline="")
            print(f"{name}/{f.name}: {len(re.findall(r'^## ', new, re.M))} headings tagged ({label})")
        else:
            print(f"{name}/{f.name}: already tagged ({label})")
