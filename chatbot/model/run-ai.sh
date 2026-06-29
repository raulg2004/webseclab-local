#!/bin/bash
# Starts the local AI Security Tutor on your own machine:
#   1. checks that Ollama is running
#   2. checks that the fine-tuned model is installed
#   3. starts the RAG inference server (serve.py) on port 5001
#
# Everything stays on localhost — no tunnel, no secret, no cloud.
# (You don't strictly need this script: running `npm start` in either app
#  auto-starts serve.py too. This is just a convenient standalone launcher.)
#
# Usage:  ./run-ai.sh

set -e
HERE="$(cd "$(dirname "$0")" && pwd)"

OLLAMA_MODEL="${OLLAMA_MODEL:-webseclab-tutor}"
PY="${PY:-python3}"

# 1. Ollama must be running
if ! curl -s --max-time 3 http://localhost:11434/api/tags >/dev/null 2>&1; then
  echo "Ollama is not running."
  echo "  Start it with:  ollama serve     (or just open the Ollama app)"
  exit 1
fi

# 2. the fine-tuned model must be installed (see README → AI Security Tutor)
if ! ollama list | grep -q "$OLLAMA_MODEL"; then
  echo "Ollama model '$OLLAMA_MODEL' is not installed."
  echo "  Follow the README (AI Security Tutor section) to install it, then re-run this."
  exit 1
fi

# 3. start serve.py (RAG + Ollama) unless it is already up
if curl -s --max-time 3 http://localhost:5001/health >/dev/null 2>&1; then
  echo "serve.py already running on port 5001."
else
  echo "starting serve.py on port 5001..."
  ( cd "$HERE" && nohup "$PY" serve.py > /tmp/webseclab_ai.log 2>&1 & )
  until curl -s --max-time 3 http://localhost:5001/health >/dev/null 2>&1; do sleep 2; done
fi

echo "AI tutor ready. Test it:  curl http://localhost:5001/health"
