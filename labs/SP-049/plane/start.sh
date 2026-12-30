#!/bin/sh
# Starts the model in a container that has no network. It listens on a socket file, and the AI service has the other end.
# Thinking is off: a small model can spend its whole answer on it, and the analyst waits.
rm -f /run/model/model.sock
if [ -f /model/player.py ]; then exec python -Bu /model/player.py /run/model/model.sock; fi
file=$(ls /model/*.gguf) || { echo "no model file in /model"; exit 1; }
exec /app/llama-server -m "$file" --host /run/model/model.sock --offline --no-ui --no-slots --reasoning off -np 1 -c 8192 -t "$THREADS"
