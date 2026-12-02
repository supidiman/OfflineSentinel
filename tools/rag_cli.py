"""OfflineSentinel RAG from the command line: embedding, retrieval and analysis directly with Ollama.

This does by hand what Open WebUI does inside its "Knowledge" feature, so every step is visible:

    index    split knowledge-base/*.md into chunks at '## ' headings, embed every chunk with
             qwen3-embedding:0.6b through Ollama's /api/embed and save the vectors to rag_index.json
    search   embed a code file the same way and print the knowledge-base chunks closest to it
    analyze  static pre-scan (filter/) + retrieval + qwen3:8b answer, i.e. the full pipeline without Open WebUI

Works on Windows, Linux and Ubuntu WSL. Python 3.8+ standard library only. Ollama must be running.

    python tools/rag_cli.py index
    python tools/rag_cli.py search  tests/cases/v01_packet_offbyone.c
    python tools/rag_cli.py analyze tests/cases/v01_packet_offbyone.c
    python tools/rag_cli.py analyze some_file.py --cpu          # CPU only (num_gpu 0)

Ollama address: --ollama http://HOST:11434, or the OLLAMA_HOST environment variable, default localhost.
"""
import argparse
import importlib.util
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KB_DIRS = [ROOT / "knowledge-base" / "cwe", ROOT / "knowledge-base" / "malware"]
INDEX_FILE = ROOT / "rag_index.json"
EMBED_MODEL = "qwen3-embedding:0.6b"
LLM_MODEL = "offlinesentinel"
QUERY_PREFIX = "Instruct: Find the document that explains the security vulnerability or malicious behavior in this code\nQuery: "
TOP_K = 4
EXT_LANG = {".py": "python", ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".js": "js", ".ts": "js",
            ".php": "php", ".java": "java", ".sh": "shell", ".ps1": "powershell"}


def ollama_url(arg):
    url = arg or os.environ.get("OLLAMA_HOST") or "http://localhost:11434"
    if not url.startswith("http"):
        url = "http://" + url
    return url.rstrip("/")


def post(base, path, data, timeout=900):
    req = urllib.request.Request(base + path, json.dumps(data).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:  # Ollama answered, but with an error
        try:
            detail = json.loads(e.read()).get("error", "")
        except Exception:
            detail = ""
        hint = ""
        if "not found" in detail and "model" in detail:
            hint = "\nPull/create the model first (ollama pull ... / model/build_model)."
        elif "llama-server" in detail:
            hint = "\nThe Ollama installation is incomplete: run the Ollama installer again."
        sys.exit(f"Ollama error {e.code} on {path}: {detail or e.reason}{hint}")
    except urllib.error.URLError as e:
        sys.exit(f"Cannot reach Ollama at {base} ({e}). Is Ollama running? (ollama serve / Ollama app)")


def embed(base, texts):
    out = []
    for i in range(0, len(texts), 16):
        out += post(base, "/api/embed", {"model": EMBED_MODEL, "input": texts[i:i + 16]})["embeddings"]
    return out


def cosine(a, b):
    return sum(x * y for x, y in zip(a, b)) / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def doc_label(text):
    m = re.search(r"^# (.+)$", text, re.M)
    return m.group(1).split(":")[0].strip() if m else "?"


def chunk_documents():
    """Same splitting as Open WebUI with our tagged headings: one chunk per '## ' section."""
    chunks = []
    for folder in KB_DIRS:
        for f in sorted(folder.glob("*.md")):
            text = f.read_text(encoding="utf-8")
            title = text.splitlines()[0].lstrip("# ").strip()
            for i, part in enumerate(text.split("\n## ")):
                body = part if i == 0 else "## " + part
                heading = body.splitlines()[0].lstrip("# ").strip()
                chunks.append({"doc": doc_label(text), "file": f.name, "heading": heading,
                               "text": f"[{title}]\n{body}"})
    return chunks


def load_filter():
    spec = importlib.util.spec_from_file_location("osfilter", ROOT / "filter" / "offlinesentinel_filter.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_index():
    if not INDEX_FILE.exists():
        sys.exit("rag_index.json not found. Run first:  python tools/rag_cli.py index")
    return json.loads(INDEX_FILE.read_text(encoding="utf-8"))


def retrieve(base, index, query_text, k=TOP_K):
    qv = embed(base, [QUERY_PREFIX + query_text])[0]
    scored = sorted(((cosine(qv, c["vector"]), c) for c in index["chunks"]), key=lambda x: -x[0])
    return scored[:k]


def read_code(path):
    if path == "-":
        return sys.stdin.read(), ""
    p = Path(path)
    if not p.is_file():
        sys.exit(f"File not found: {path}")
    return p.read_text(encoding="utf-8", errors="replace"), EXT_LANG.get(p.suffix.lower(), "")


# --------------------------------------------------------------------------------------------- commands

def cmd_index(a):
    base = ollama_url(a.ollama)
    chunks = chunk_documents()
    print(f"Knowledge base: {len({c['file'] for c in chunks})} documents -> {len(chunks)} chunks")
    print(f"Embedding with {EMBED_MODEL} via {base}/api/embed ...")
    t0 = time.time()
    vectors = embed(base, [c["text"] for c in chunks])
    for c, v in zip(chunks, vectors):
        c["vector"] = [round(x, 6) for x in v]
    INDEX_FILE.write_text(json.dumps({"embed_model": EMBED_MODEL, "created": time.strftime("%Y-%m-%d %H:%M"),
                                      "dimensions": len(vectors[0]), "chunks": chunks}), encoding="utf-8")
    print(f"Done in {time.time() - t0:.1f} s: {len(vectors)} vectors of {len(vectors[0])} dimensions "
          f"-> {INDEX_FILE.name} ({INDEX_FILE.stat().st_size // 1024} KB)")


def cmd_search(a):
    base = ollama_url(a.ollama)
    index = load_index()
    code, _ = read_code(a.file)
    print(f"Closest knowledge-base chunks for {a.file}:")
    for score, c in retrieve(base, index, code, a.k):
        print(f"  {score:.3f}  {c['doc']:<20} {c['heading']}")


def cmd_analyze(a):
    base = ollama_url(a.ollama)
    index = load_index()
    code, lang = read_code(a.file)
    lang = a.lang or lang
    msg = (f"Analyze this {lang} code:" if lang else "Analyze this code:") + f"\n```{lang}\n{code.rstrip()}\n```"
    if not a.no_static:
        osfilter = load_filter()
        msg, reports = osfilter.augment_message(msg)
        m = re.search(r"Preliminary verdict: ([A-Z ]+)", reports[0]) if reports else None
        print(f"[1/3] Static pre-scan: {m.group(1).strip() if m else 'no code found'}")
    else:
        print("[1/3] Static pre-scan: skipped (--no-static)")
    hits = retrieve(base, index, msg, a.k)
    print("[2/3] Knowledge base: " + ", ".join(f"{c['doc']} ({s:.2f})" for s, c in hits))
    template = (ROOT / "setup" / "rag_template.txt").read_text(encoding="utf-8")
    context = "\n\n---\n\n".join(c["text"] for _, c in hits)
    user = template.replace("{{CONTEXT}}", context) + "\n\n" + msg
    system = (ROOT / "model" / "system_prompt.md").read_text(encoding="utf-8")
    options = {"temperature": 0, "seed": 42, "num_ctx": 8192}
    if a.cpu:
        options["num_gpu"] = 0
    print(f"[3/3] {a.model} is analyzing{' on the CPU' if a.cpu else ''}...")
    t0 = time.time()
    reply = post(base, "/api/chat", {"model": a.model, "stream": False, "think": False, "options": options,
                                     "messages": [{"role": "system", "content": system},
                                                  {"role": "user", "content": user}]})
    print(f"      ({time.time() - t0:.1f} s)\n")
    print(reply["message"]["content"].strip())


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="OfflineSentinel RAG with Ollama (no Open WebUI needed)")
    p.add_argument("--ollama", help="Ollama URL (default: $OLLAMA_HOST or http://localhost:11434)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("index", help="embed the knowledge base into rag_index.json")
    s = sub.add_parser("search", help="show the knowledge-base chunks closest to a code file")
    s.add_argument("file", help="code file, or - for standard input")
    s.add_argument("-k", type=int, default=TOP_K)
    an = sub.add_parser("analyze", help="full pipeline: pre-scan + RAG + LLM")
    an.add_argument("file", help="code file, or - for standard input")
    an.add_argument("-k", type=int, default=TOP_K)
    an.add_argument("--lang", help="language if it cannot be guessed from the extension")
    an.add_argument("--model", default=LLM_MODEL)
    an.add_argument("--cpu", action="store_true", help="run the model on the CPU only")
    an.add_argument("--no-static", action="store_true", help="skip the static pre-scan")
    a = p.parse_args()
    {"index": cmd_index, "search": cmd_search, "analyze": cmd_analyze}[a.cmd](a)


if __name__ == "__main__":
    main()
