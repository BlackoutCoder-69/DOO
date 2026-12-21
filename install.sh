#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
SHARE_DIR="$PREFIX/share/doo"
TOOLS_DIR="${TOOLS_DIR:-$HOME/tools}"
GO_BIN="${GOBIN:-$HOME/go/bin}"
DNSREAPER_DIR="${DNSREAPER_DIR:-$TOOLS_DIR/dnsReaper}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

WITH_DEPS=1
SYSTEM_WIDE=0
VERIFY=1

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --no-deps      Install doo only (skip tool dependencies)
  --deps         Install tool dependencies (default)
  --system       Also install /usr/local/bin/doo (uses sudo)
  --no-verify    Skip post-install verification
  -h, --help     Show help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-deps) WITH_DEPS=0; shift ;;
    --deps) WITH_DEPS=1; shift ;;
    --system) SYSTEM_WIDE=1; shift ;;
    --no-verify) VERIFY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

log() { printf '[*] %s\n' "$*"; }
ok()  { printf '[+] %s\n' "$*"; }
warn(){ printf '[!] %s\n' "$*"; }

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

have() { command -v "$1" >/dev/null 2>&1; }

ensure_path_line() {
  local add_path_line='export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"'
  local rc added=0
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [ -f "$rc" ]; then
      if ! grep -Fq '.local/bin' "$rc"; then
        printf '\n# doo\n%s\n' "$add_path_line" >> "$rc"
        ok "Added PATH to $(basename "$rc")"
        added=1
      fi
    fi
  done
  if [ $added -eq 0 ]; then
    log "PATH already configured in shell rc (or no rc file found)"
  fi
  export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
}

install_doo() {
  log "Installing doo..."
  mkdir -p "$BIN_DIR" "$SHARE_DIR"
  install -m 0755 "$SRC_DIR/doo" "$SHARE_DIR/doo"
  install -m 0755 "$SRC_DIR/recon.sh" "$SHARE_DIR/recon.sh"
  ln -sf "$SHARE_DIR/doo" "$BIN_DIR/doo"
  ok "Installed: $BIN_DIR/doo"

  if [ "$SYSTEM_WIDE" = "1" ]; then
    if [ -n "$SUDO" ] || [ "$(id -u)" -eq 0 ]; then
      log "Installing system-wide command to /usr/local/bin/doo"
      $SUDO ln -sf "$SHARE_DIR/doo" /usr/local/bin/doo
      ok "System command installed: /usr/local/bin/doo"
    else
      warn "sudo not found; skipped system-wide install"
    fi
  fi
}

install_apt_deps() {
  local pkgs=(
    python3 python3-venv python3-pip git curl jq dnsutils whois
    nmap whatweb nikto dnsrecon amass golang-go
  )
  log "Installing system packages (apt)..."
  $SUDO apt update
  $SUDO apt install -y "${pkgs[@]}"
  ok "System packages installed"
}

install_go_tools() {
  if ! have go; then
    warn "go not found; skipping Go-based tools"
    return 0
  fi
  mkdir -p "$GO_BIN"
  export GOBIN="$GO_BIN"
  log "Installing Go tools to $GO_BIN..."
  local pkg
  for pkg in     github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest     github.com/projectdiscovery/dnsx/cmd/dnsx@latest     github.com/projectdiscovery/httpx/cmd/httpx@latest     github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest     github.com/lc/gau/v2/cmd/gau@latest     github.com/tomnomnom/waybackurls@latest     github.com/haccer/subjack@latest
  do
    log "go install $(basename "${pkg%@*}")..."
    go install -v "$pkg" || warn "failed to install $pkg"
  done
  ok "Go tools install step finished"
}

install_dnsreaper() {
  mkdir -p "$TOOLS_DIR"
  if [ -d "$DNSREAPER_DIR/.git" ]; then
    log "Updating dnsReaper in $DNSREAPER_DIR..."
    git -C "$DNSREAPER_DIR" pull --ff-only || warn "dnsReaper update failed; using existing copy"
  elif [ -d "$DNSREAPER_DIR" ] && [ -f "$DNSREAPER_DIR/main.py" ]; then
    log "dnsReaper already present at $DNSREAPER_DIR"
  else
    log "Cloning dnsReaper to $DNSREAPER_DIR..."
    git clone --depth 1 https://github.com/punk-security/dnsReaper.git "$DNSREAPER_DIR"
  fi

  if [ ! -f "$DNSREAPER_DIR/main.py" ]; then
    warn "dnsReaper main.py not found at $DNSREAPER_DIR"
    return 0
  fi

  log "Setting up dnsReaper Python venv..."
  if [ ! -x "$DNSREAPER_DIR/venv/bin/python" ]; then
    python3 -m venv "$DNSREAPER_DIR/venv"
  fi
  "$DNSREAPER_DIR/venv/bin/pip" install --disable-pip-version-check -r "$DNSREAPER_DIR/requirements.txt"
  ok "dnsReaper ready: $DNSREAPER_DIR"
}

verify_tools() {
  log "Verifying installation..."
  local missing=0
  local cmd

  if have doo; then
    ok "command: doo -> $(command -v doo)"
  else
    warn "command not found in PATH: doo (open a new terminal or export PATH=\"$BIN_DIR:\$PATH\")"
  fi

  for cmd in python3 whois dig dnsrecon whatweb subfinder amass curl jq dnsx httpx gau waybackurls nmap nuclei nikto; do
    if have "$cmd"; then
      ok "tool: $cmd"
    else
      warn "missing: $cmd"
      missing=1
    fi
  done

  if [ -x "${SUBJACK_BIN:-$HOME/go/bin/subjack}" ] || have subjack; then
    ok "tool: subjack"
  else
    warn "missing: subjack"
    missing=1
  fi

  if [ -f "$DNSREAPER_DIR/main.py" ] && [ -x "$DNSREAPER_DIR/venv/bin/python" ]; then
    if "$DNSREAPER_DIR/venv/bin/python" -c "import dns, requests" >/dev/null 2>&1; then
      ok "tool: dnsreaper (venv ready)"
    else
      warn "dnsreaper venv missing deps"
      missing=1
    fi
  else
    warn "missing: dnsreaper"
    missing=1
  fi

  if [ "$missing" -eq 0 ]; then
    ok "Verification passed"
  else
    warn "Verification finished with missing tools (see above)"
  fi

  if have doo; then
    echo
    log "doo preflight:"
    doo --check || true
  fi
}

install_doo
ensure_path_line

if [ "$WITH_DEPS" -eq 1 ]; then
  if have apt; then
    install_apt_deps
  else
    warn "apt not found; install system packages manually (python3 git curl jq dnsutils whois nmap whatweb nikto dnsrecon amass golang-go)"
  fi
  install_go_tools
  install_dnsreaper
else
  log "Skipping dependency install (--no-deps)"
fi

if [ "$VERIFY" -eq 1 ]; then
  echo
  verify_tools
fi

echo
if have doo; then
  ok "Ready. Run: doo"
else
  ok "Installed. Open a new terminal or run: export PATH=\"$BIN_DIR:\$PATH\""
  ok "Then run: doo"
fi
