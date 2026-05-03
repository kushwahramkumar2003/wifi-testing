#!/usr/bin/env bash
# NetRecon launcher — activates the venv and runs netrecon
# Usage: sudo ./nr [command] [options]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python3"
NETRECON_MAIN="$SCRIPT_DIR/netrecon/main.py"

if [ ! -f "$VENV_PYTHON" ]; then
    echo "Error: Virtual environment not found."
    echo "Run: python3 -m venv .venv && .venv/bin/pip install -e ."
    exit 1
fi

exec "$VENV_PYTHON" "$NETRECON_MAIN" "$@"
