#!/usr/bin/env bash
set -euo pipefail

# Backward-compatible wrapper. Prefer: ./install.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/../install.sh" --deps "$@"
