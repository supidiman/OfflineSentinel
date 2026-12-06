"""Builds rag.zip, the delivery package: knowledge base + filter + model + setup + tools + tutorial + examples.

    python tools/make_rag_zip.py          # -> rag.zip in the project root

Everything is placed under a top-level "rag/" folder. Test cases from tests/cases are copied to rag/examples.
Generated or personal files (rag_index.json, test results, __pycache__) are left out.
"""
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "rag.zip"
INCLUDE = [
    "HOW_TO_IMPLEMENT.md", "LICENSE",
    "knowledge-base",
    "filter/offlinesentinel_filter.py",
    "model/system_prompt.md", "model/Modelfile", "model/build_model.ps1", "model/build_model.sh",
    "setup/rag_template.txt", "setup/install.ps1", "setup/configure_webui.ps1", "setup/start_webui.ps1", "setup/start_webui.sh", "setup/reset_password.ps1",
    "tools/rag_cli.py",
]
EXAMPLES = ROOT / "tests" / "cases"
SKIP = {"__pycache__", "rag_index.json", ".DS_Store"}


def write(z, path, name):
    """Stores the file with normal permissions (rw-r--r--, scripts rwxr-xr-x) whatever they are on disk,
    so Linux/WSL users can edit and regenerate files such as model/Modelfile."""
    info = zipfile.ZipInfo(name, date_time=time.localtime(path.stat().st_mtime)[:6])
    info.compress_type = zipfile.ZIP_DEFLATED
    mode = 0o755 if path.suffix in (".sh", ".py") else 0o644
    info.external_attr = (0o100000 | mode) << 16
    z.writestr(info, path.read_bytes())


def add(z, path, arc):
    if path.is_dir():
        for p in sorted(path.rglob("*")):
            if p.is_file() and not (set(p.parts) & SKIP):
                write(z, p, f"rag/{arc}/{p.relative_to(path).as_posix()}")
    else:
        write(z, path, f"rag/{arc}")


def main():
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
        for item in INCLUDE:
            p = ROOT / item
            if not p.exists():
                raise SystemExit(f"missing: {item}")
            add(z, p, item)
        add(z, EXAMPLES, "examples")
    with zipfile.ZipFile(OUT) as z:
        names = z.namelist()
    print(f"{OUT.name}: {len(names)} files, {OUT.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
