#!/usr/bin/env bash
#
# doo recon engine v2.0 — modular, parallel, cross-validated
#
set -uo pipefail

VERSION="2.0"

# ---------------------------------------------------------------------------
# Resolve script directory
# ---------------------------------------------------------------------------
SOURCE="${BASH_SOURCE[0]}"
while [ -L "$SOURCE" ]; do
  DIR="$(cd "$(dirname "$SOURCE")" && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
done
SCRIPT_DIR="$(cd "$(dirname "$SOURCE")" && pwd)"
export SCRIPT_DIR

# ---------------------------------------------------------------------------
# Source core library
# ---------------------------------------------------------------------------
# shellcheck source=lib/core.sh
source "$SCRIPT_DIR/lib/core.sh"

# ---------------------------------------------------------------------------
# Defaults / globals
# ---------------------------------------------------------------------------
TARGET=""
OUTBASE=""
FROM=0
TO=999
FORCE=0
SKIP=""
QUIET=0

OUT=""
STATE=""
DATA=""
STAGES_DIR=""
LOGFILE=""
SDIR=""

# ---------------------------------------------------------------------------
# Stage registry — module name : file
# ---------------------------------------------------------------------------
STAGE_NAMES=(
  whois dns subdomains wildcard resolve fingerprint waf
  takeover_a takeover_b merge_takeover takeover_proof
  live screenshot urls js_extract ports vuln_scan webmisconfig
  validate report
)

STAGE_FILES=()
for _sf_i in "${!STAGE_NAMES[@]}"; do
  _sf_num=$(printf '%02d' "$((_sf_i + 1))")
  STAGE_FILES+=("$SCRIPT_DIR/modules/${_sf_num}_${STAGE_NAMES[$_sf_i]}.sh")
done

# ---------------------------------------------------------------------------
# Display labels for stages
# ---------------------------------------------------------------------------
stage_display_label() {
  case "$1" in
    takeover_a) echo "takeover-a" ;;
    takeover_b) echo "takeover-b" ;;
    merge_takeover) echo "merge-takeover" ;;
    takeover_proof) echo "takeover-proof" ;;
    live) echo "live-probe" ;;
    urls) echo "url-collect" ;;
    ports) echo "port-scan" ;;
    vuln_scan) echo "vuln-scan" ;;
    webmisconfig) echo "web-misconfig" ;;
    wildcard) echo "wildcard-filter" ;;
    js_extract) echo "js-extract" ;;
    waf) echo "waf-detect" ;;
    validate) echo "cross-validate" ;;
    *) echo "$1" ;;
  esac
}

# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------
usage() {
  cat <<EOF
${C_B}doo recon${C_RESET} v${VERSION} — modular recon engine

Usage: $0 <domain-or-ip> [options]

Options:
  -o, --out DIR      Output directory (default: <target>)
      --from N       Start at stage N (inclusive)
      --to N         Stop after stage N (inclusive)
      --skip a,b     Comma-separated stage names to skip
      --force        Re-run stages even if marked done
      --list         List stages and exit
  -c, --config FILE  Config file (default: config/doo.conf)
  -q, --quiet        Less console output
  -h, --help         Show this help

Stages (${#STAGE_NAMES[@]} total):
EOF
  for i in "${!STAGE_NAMES[@]}"; do
    printf "  %2d  %s\n" "$((i+1))" "$(stage_display_label "${STAGE_NAMES[$i]}")"
  done
}

# ---------------------------------------------------------------------------
# Arg parsing
# ---------------------------------------------------------------------------
CONFIG_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --list)    for i in "${!STAGE_NAMES[@]}"; do printf '%2d  %s\n' "$((i+1))" "$(stage_display_label "${STAGE_NAMES[$i]}")"; done; exit 0 ;;
    -o|--out)  OUTBASE="${2:-}"; shift 2 ;;
    --from)    FROM="${2:-0}"; shift 2 ;;
    --to)      TO="${2:-999}"; shift 2 ;;
    --skip)    SKIP="${2:-}"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    -c|--config) CONFIG_FILE="${2:-}"; shift 2 ;;
    -q|--quiet) QUIET=1; shift ;;
    -*)        err "unknown option: $1"; usage; exit 1 ;;
    *)         if [ -z "$TARGET" ]; then TARGET="$1"; else err "unexpected extra arg: $1"; exit 1; fi; shift ;;
  esac
done

if [ -z "$TARGET" ]; then usage; exit 1; fi

TARGET="${TARGET#http://}"; TARGET="${TARGET#https://}"; TARGET="${TARGET%%/*}"

# ---------------------------------------------------------------------------
# Load config
# ---------------------------------------------------------------------------
if [ -n "$CONFIG_FILE" ] && [ -f "$CONFIG_FILE" ]; then
  load_config "$CONFIG_FILE"
elif [ -f "$HOME/.config/doo/doo.conf" ]; then
  load_config "$HOME/.config/doo/doo.conf"
elif [ -f "$SCRIPT_DIR/config/doo.conf" ]; then
  load_config "$SCRIPT_DIR/config/doo.conf"
fi

# resolve dnsReaper dir
resolve_dnsreaper_dir() {
  local c
  for c in "${DNSREAPER_DIR:-}" "$SCRIPT_DIR" "$HOME/tools/dnsReaper" "$HOME/dnsReaper" "/opt/dnsReaper"; do
    if [ -n "$c" ] && [ -f "$c/main.py" ]; then printf '%s' "$c"; return 0; fi
  done
  printf '%s' "${DNSREAPER_DIR:-$HOME/tools/dnsReaper}"
}
DNSREAPER_DIR="$(resolve_dnsreaper_dir)"
export DNSREAPER_DIR
export SUBJACK_BIN="${SUBJACK_BIN:-$HOME/go/bin/subjack}"

# ---------------------------------------------------------------------------
# Setup directories
# ---------------------------------------------------------------------------
SAFE_TARGET="$(echo "$TARGET" | tr '/\\:' '_')"
OUT="${OUTBASE:-$SAFE_TARGET}"
STATE="$OUT/state"
DATA="$OUT/data"
STAGES_DIR="$OUT/stages"
LOGDIR="$OUT/logs"
LOGFILE="$LOGDIR/recon.log"

mkdir -p "$STATE" "$DATA" "$STAGES_DIR" "$LOGDIR" || { echo "cannot create $OUT"; exit 1; }
[ -f "$LOGFILE" ] && [ "$FORCE" -eq 0 ] && info "Resuming in existing output dir: $OUT"
: >> "$LOGFILE"
[ "$FROM" -eq 0 ] && FROM=1

# Export for modules
export TARGET OUT STATE DATA STAGES_DIR LOGFILE VERSION QUIET
export SUBJACK_BIN DNSREAPER_DIR
export THREADS DNS_THREADS RESOLVERS RATE_LIMIT_DELAY
export TIMEOUT_SHORT TIMEOUT_MEDIUM TIMEOUT_LONG
export NMAP_PORTS NMAP_SCAN_SUBS NMAP_MAX_HOSTS
export NUCLEI_SEVERITY NUCLEI_TEMPLATES NUCLEI_EXCLUDE
export SCREENSHOT_THREADS MAX_SCREENSHOTS
export HTML_REPORT JSON_REPORT
export SECURITYTRAILS_API_KEY SHODAN_API_KEY VIRUSTOTAL_API_KEY CHAOS_API_KEY GITHUB_TOKEN
export WORDLIST MAX_PARALLEL

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
info "${C_B}doo recon v$VERSION${C_RESET} target=${C_B}$TARGET${C_RESET} out=$OUT"
info "stages: ${#STAGE_NAMES[@]} | from=$FROM to=$TO skip=${SKIP:-none}"
START_TS=$(date +%s)

for i in "${!STAGE_NAMES[@]}"; do
  idx=$((i+1))
  name="${STAGE_NAMES[$i]}"
  dirnum=$(printf '%02d' "$idx")
  SDIR="$STAGES_DIR/${dirnum}_${name}"
  export SDIR

  [ "$idx" -lt "$FROM" ] && continue
  [ "$idx" -gt "$TO" ]   && continue

  case ",$SKIP," in *",$name,"*) info "stage $idx ($(stage_display_label "$name")): skipped (--skip)"; continue ;; esac

  if is_done "$name" && [ "$FORCE" -eq 0 ]; then
    ok "stage $idx ($(stage_display_label "$name")): already done, skipping"
    continue
  fi

  mkdir -p "$SDIR"
  clear_done "$name"

  module_file="${STAGE_FILES[$i]}"
  if [ ! -f "$module_file" ]; then
    warn "module not found: $module_file, skipping stage $idx"
    continue
  fi

  info "${C_B}===== Stage $idx: $(stage_display_label "$name") =====${C_RESET}"
  t0=$(date +%s)

  # source module and run
  (
    # shellcheck source=/dev/null
    source "$SCRIPT_DIR/lib/core.sh"
    source "$module_file"
    run
  )
  rc=$?

  t1=$(date +%s)
  if [ $rc -eq 0 ]; then
    mark_done "$name"
    ok "stage $idx ($(stage_display_label "$name")) finished in $((t1-t0))s"
  else
    warn "stage $idx ($(stage_display_label "$name")) failed (rc=$rc) in $((t1-t0))s"
  fi
done

END_TS=$(date +%s)
info "All requested stages complete in $((END_TS-START_TS))s"
info "Reports: $OUT/report.md | $OUT/report.html | $OUT/report.json"
info "Logs: $LOGDIR"
