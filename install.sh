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
  log "Installing doo v2.0 (modular engine)..."
  mkdir -p "$BIN_DIR" "$SHARE_DIR" "$SHARE_DIR/lib" "$SHARE_DIR/modules" "$SHARE_DIR/config"

  # core files
  install -m 0755 "$SRC_DIR/doo" "$SHARE_DIR/doo"
  install -m 0755 "$SRC_DIR/recon.sh" "$SHARE_DIR/recon.sh"

  # library
  install -m 0644 "$SRC_DIR/lib/core.sh" "$SHARE_DIR/lib/core.sh"

  # config
  install -m 0644 "$SRC_DIR/config/doo.conf" "$SHARE_DIR/config/doo.conf"

  # modules
  for mod in "$SRC_DIR"/modules/*.sh; do
    install -m 0644 "$mod" "$SHARE_DIR/modules/$(basename "$mod")"
  done

  ln -sf "$SHARE_DIR/doo" "$BIN_DIR/doo"
  ok "Installed: $BIN_DIR/doo ($(ls "$SHARE_DIR/modules/"*.sh 2>/dev/null | wc -l) modules)"

  # create user config dir
  mkdir -p "$HOME/.config/doo"
  if [ ! -f "$HOME/.config/doo/doo.conf" ]; then
    cp "$SHARE_DIR/config/doo.conf" "$HOME/.config/doo/doo.conf"
    ok "Config template: ~/.config/doo/doo.conf"
  fi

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
    nmap whatweb nikto dnsrecon amass golang-go wafw00f
  )
  log "Installing system packages (apt)..."
  $SUDO apt update
  $SUDO apt install -y "${pkgs[@]}" || warn "some packages may not be available"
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

  local -a go_packages=(
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
    "github.com/projectdiscovery/asnmap/cmd/asnmap@latest"
    "github.com/lc/gau/v2/cmd/gau@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/haccer/subjack@latest"
    "github.com/hakluke/hakrawler@latest"
    "github.com/sensepost/gowitness@latest"
  )

  for pkg in "${go_packages[@]}"; do
    local name
    name="$(basename "${pkg%@*}")"
    log "go install $name..."
    go install -v "$pkg" 2>/dev/null || warn "failed to install $pkg"
  done
  ok "Go tools install step finished"
}

install_pip_tools() {
  if ! have pip3 && ! have pip; then
    warn "pip not found; skipping pip-based tools"
    return 0
  fi
  local pip_cmd="pip3"
  have pip3 || pip_cmd="pip"

  log "Installing pip tools..."
  $pip_cmd install --user wafw00f 2>/dev/null || warn "wafw00f pip install failed"
  ok "Pip tools installed"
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
  local missing=0 optional_missing=0

  if have doo; then
    ok "command: doo -> $(command -v doo)"
  else
    warn "command not found in PATH: doo (open a new terminal or export PATH=\"$BIN_DIR:\$PATH\")"
  fi

  echo
  log "Core tools:"
  for cmd in python3 curl jq dig whois; do
    if have "$cmd"; then ok "  $cmd"; else warn "  missing: $cmd"; missing=1; fi
  done

  echo
  log "Subdomain enumeration:"
  for cmd in subfinder amass shuffledns puredns; do
    if have "$cmd"; then ok "  $cmd"; else warn "  missing: $cmd (optional)"; optional_missing=1; fi
  done

  echo
  log "Resolution & probing:"
  for cmd in dnsx httpx; do
    if have "$cmd" || have httpx-toolkit; then ok "  $cmd"; else warn "  missing: $cmd"; missing=1; fi
  done

  echo
  log "Scanning:"
  for cmd in nmap nuclei nikto wafw00f; do
    if have "$cmd"; then ok "  $cmd"; else warn "  missing: $cmd (optional)"; optional_missing=1; fi
  done

  echo
  log "URL collection & crawling:"
  for cmd in gau waybackurls katana hakrawler; do
    if have "$cmd"; then ok "  $cmd"; else warn "  missing: $cmd (optional)"; optional_missing=1; fi
  done

  echo
  log "Screenshot:"
  for cmd in gowitness aquatone; do
    if have "$cmd"; then ok "  $cmd"; else warn "  missing: $cmd (optional)"; optional_missing=1; fi
  done

  echo
  log "Takeover detection:"
  if [ -x "${SUBJACK_BIN:-$HOME/go/bin/subjack}" ] || have subjack; then
    ok "  subjack"
  else
    warn "  missing: subjack (optional)"
    optional_missing=1
  fi

  if [ -f "$DNSREAPER_DIR/main.py" ] && [ -x "$DNSREAPER_DIR/venv/bin/python" ]; then
    if "$DNSREAPER_DIR/venv/bin/python" -c "import dns, requests" >/dev/null 2>&1; then
      ok "  dnsreaper (venv ready)"
    else
      warn "  dnsreaper venv missing deps"
    fi
  else
    warn "  missing: dnsreaper (optional)"
    optional_missing=1
  fi

  echo
  if [ "$missing" -eq 0 ]; then
    ok "Core verification passed"
    [ "$optional_missing" -eq 1 ] && warn "Some optional tools are missing (the tool will work without them)"
  else
    warn "Verification finished with missing core tools"
  fi

  if have doo; then
    echo
    log "Running doo preflight..."
    doo --check || true
  fi
}

install_doo
ensure_path_line

if [ "$WITH_DEPS" -eq 1 ]; then
  if have apt; then
    install_apt_deps
  else
    warn "apt not found; install system packages manually"
  fi
  install_go_tools
  install_pip_tools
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
