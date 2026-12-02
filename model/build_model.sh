#!/usr/bin/env bash
# Generates the Modelfile from system_prompt.md and creates the "offlinesentinel" model in Ollama.
# Linux / Ubuntu WSL counterpart of build_model.ps1.
# Usage:
#   bash model/build_model.sh          # uses the GPU if there is one
#   bash model/build_model.sh --cpu    # CPU only (num_gpu 0)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
GPU_LINE=""
[ "${1:-}" = "--cpu" ] && GPU_LINE=$'PARAMETER num_gpu 0\n'

{
  printf 'FROM qwen3:8b\n%sPARAMETER num_ctx 8192\nPARAMETER temperature 0\nPARAMETER seed 42\nPARAMETER top_p 0.9\nSYSTEM """\n' "$GPU_LINE"
  tr -d '\r' < "$DIR/system_prompt.md"
  printf '\n"""\n'
} > "$DIR/Modelfile"

ollama create offlinesentinel -f "$DIR/Modelfile"
