#!/usr/bin/env bash
# OfflineSentinel: starts Open WebUI offline, connected to Ollama.
# Linux / Ubuntu WSL counterpart of start_webui.ps1 (same settings).
# Prerequisite: Docker and Ollama are running with qwen3:8b, qwen3-embedding:0.6b and offlinesentinel.
# Usage:
#   bash setup/start_webui.sh              # -> http://localhost:3000
#   bash setup/start_webui.sh --recreate   # recreate the container to apply new settings (data is kept)
# Environment: PORT (default 3000), OLLAMA_URL (default: Ollama on this machine, reached from the container)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
NAME=open-webui
PORT="${PORT:-3000}"
IMAGE="ghcr.io/open-webui/open-webui:main"
OLLAMA_URL="${OLLAMA_URL:-http://host.docker.internal:11434}"

command -v docker >/dev/null || { echo "Docker not found (see HOW_TO_IMPLEMENT.md)." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running. Start it, then run this again." >&2; exit 1; }
curl -fsS --max-time 5 http://localhost:11434/api/version >/dev/null 2>&1 || \
  echo "Warning: Ollama is not answering on port 11434 (sudo systemctl start ollama)." >&2

exists=$(docker ps -a --format '{{.Names}}' | grep -cx "$NAME" || true)
if [ "$exists" = "1" ] && [ "${1:-}" = "--recreate" ]; then
  echo "Recreating the '$NAME' container (data is kept)..."
  docker rm -f "$NAME" >/dev/null
  exists=0
fi

if [ "$exists" = "1" ]; then
  echo "The '$NAME' container already exists, starting it..."
  docker start "$NAME" >/dev/null
else
  # Same reasons as in start_webui.ps1: fixed settings, no extra LLM calls, CWE-friendly RAG template
  RAG_TEMPLATE="$(tr -d '\r' < "$DIR/rag_template.txt" | tr '"' "'")"
  KEY_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/OfflineSentinel/webui_secret_key"
  if [ ! -f "$KEY_FILE" ]; then
    mkdir -p "$(dirname "$KEY_FILE")"
    head -c 32 /dev/urandom | base64 > "$KEY_FILE"
    chmod 600 "$KEY_FILE"
  fi
  docker run -d --name "$NAME" -p "${PORT}:8080" \
    -e "RAG_TEMPLATE=$RAG_TEMPLATE" \
    -e "RAG_EMBEDDING_QUERY_PREFIX=Instruct: Find the document that explains the security vulnerability or malicious behavior in this code
Query: " \
    -e "WEBUI_SECRET_KEY=$(cat "$KEY_FILE")" \
    -e ENABLE_PERSISTENT_CONFIG=false \
    -e ENABLE_RETRIEVAL_QUERY_GENERATION=false \
    -e ENABLE_TITLE_GENERATION=false \
    -e ENABLE_TAGS_GENERATION=false \
    -e ENABLE_FOLLOW_UP_GENERATION=false \
    -e ENABLE_AUTOCOMPLETE_GENERATION=false \
    --add-host=host.docker.internal:host-gateway \
    -e "OLLAMA_BASE_URL=$OLLAMA_URL" \
    -e "RAG_OLLAMA_BASE_URL=$OLLAMA_URL" \
    -e RAG_EMBEDDING_ENGINE=ollama \
    -e RAG_EMBEDDING_MODEL=qwen3-embedding:0.6b \
    -e CHUNK_SIZE=1000 \
    -e CHUNK_OVERLAP=150 \
    -e RAG_TOP_K=4 \
    -e RAG_EMBEDDING_BATCH_SIZE=1 \
    -e ENABLE_ASYNC_EMBEDDING=false \
    -e RAG_EMBEDDING_CONCURRENT_REQUESTS=1 \
    -e OFFLINE_MODE=true \
    -e HF_HUB_OFFLINE=1 \
    -e ENABLE_WEB_SEARCH=false \
    -e ENABLE_OPENAI_API=false \
    -e ENABLE_EVALUATION_ARENA_MODELS=false \
    -e ANONYMIZED_TELEMETRY=false \
    -e SCARF_NO_ANALYTICS=true \
    -e DO_NOT_TRACK=true \
    -v open-webui:/app/backend/data \
    --restart unless-stopped \
    "$IMAGE" >/dev/null
fi

echo "Starting Open WebUI (the first start can take 1-2 minutes)..."
for _ in $(seq 60); do
  if curl -sf "http://localhost:${PORT}/health" >/dev/null; then
    echo "Ready: http://localhost:${PORT}"
    exit 0
  fi
  sleep 5
done
echo "Timed out. For logs: docker logs $NAME"
exit 1
