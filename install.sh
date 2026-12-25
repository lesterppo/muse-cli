#!/bin/sh
set -eu
mkdir -p "$HOME/.local/bin"
cp "$(dirname "$0")/muse_web_api.py" "$HOME/.local/bin/muse-cli"
cp "$(dirname "$0")/catalog.json" "$HOME/.local/bin/catalog.json" 2>/dev/null || true
chmod +x "$HOME/.local/bin/muse-cli"
echo "installed: $HOME/.local/bin/muse-cli"
echo "next: muse-cli --import-cookies JARFILE && muse-cli doctor && muse-cli map"
