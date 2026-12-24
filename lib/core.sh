#!/usr/bin/env bash
# lib/core.sh — shared functions for doo modules
# Sourced by the orchestrator and each module.

# ---------------------------------------------------------------------------
# Colors
# ---------------------------------------------------------------------------
C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'
C_G=$'\033[32m'; C_Y=$'\033[33m'; C_R=$'\033[31m'; C_C=$'\033[36m'; C_M=$'\033[35m'

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
log()  { printf '%s[%s]%s %s\n' "$C_DIM" "$(date +%H:%M:%S)" "$C_RESET" "$*" | tee -a "${LOGFILE:-/dev/null}"; }
info() { [ "${QUIET:-0}" -eq 1 ] && return; printf '%s[%s]%s %s\n' "$C_C" "$(date +%H:%M:%S)" "$C_RESET" "$*" | tee -a "${LOGFILE:-/dev/null}"; }
ok()   { printf '%s[%s] OK %s%s\n' "$C_G" "$(date +%H:%M:%S)" "$*" "$C_RESET" | tee -a "${LOGFILE:-/dev/null}"; }
warn() { printf '%s[%s] WARN %s%s\n' "$C_Y" "$(date +%H:%M:%S)" "$*" "$C_RESET" | tee -a "${LOGFILE:-/dev/null}"; }
err()  { printf '%s[%s] ERR %s%s\n' "$C_R" "$(date +%H:%M:%S)" "$*" "$C_RESET" | tee -a "${LOGFILE:-/dev/null}" >&2; }

# ---------------------------------------------------------------------------
# Tool detection
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

have_any() {
  local t
  for t in "$@"; do
    case "$t" in
      subjack)
        [ -x "${SUBJACK_BIN:-}" ] && return 0
        command -v subjack >/dev/null 2>&1 && return 0
        ;;
      dnsreaper)
        [ -f "${DNSREAPER_DIR:-}/main.py" ] && return 0
        ;;
      httpx)
        command -v httpx-toolkit >/dev/null 2>&1 && return 0
        command -v httpx >/dev/null 2>&1 && return 0
        ;;
      *)
        command -v "$t" >/dev/null 2>&1 && return 0
        ;;
    esac
  done
  return 1
}

httpx_bin() {
  if have httpx-toolkit; then echo "httpx-toolkit"
  elif have httpx; then echo "httpx"
  else return 1; fi
}

# ---------------------------------------------------------------------------
# State management
# ---------------------------------------------------------------------------
mark_done()  { : > "$STATE/$1.done"; }
is_done()    { [ -f "$STATE/$1.done" ]; }
clear_done() { rm -f "$STATE/$1.done"; }

# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------
count_lines() {
  if [ -f "$1" ] && [ -s "$1" ]; then
    wc -l < "$1" | tr -d ' '
  else
    echo 0
  fi
}

merge_dedup() {
  local out="$1"; shift
  cat "$@" 2>/dev/null | tr 'A-Z' 'a-z' | sed 's/\*\.//g' | sort -u > "$out"
}

safe_name() {
  echo "$1" | tr '/\\:*?"<>|' '_________'
}

# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------
load_config() {
  local conf="${1:-}"
  [ -z "$conf" ] && conf="$SCRIPT_DIR/config/doo.conf"
  if [ -f "$conf" ]; then
    # shellcheck source=/dev/null
    source "$conf"
  fi
}

# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------
rate_wait() {
  local delay="${RATE_LIMIT_DELAY:-0}"
  [ "$delay" -gt 0 ] 2>/dev/null && sleep "$delay"
}

# ---------------------------------------------------------------------------
# Parallel execution helper
# ---------------------------------------------------------------------------
run_parallel() {
  local max_jobs="${MAX_PARALLEL:-4}"
  local -a pids=()
  local -a names=()
  local fn name

  for arg in "$@"; do
    fn="${arg%%:*}"
    name="${arg#*:}"
    [ -z "$name" ] && name="$fn"

    "$fn" &
    pids+=($!)
    names+=("$name")

    while [ "$(jobs -rp | wc -l)" -ge "$max_jobs" ]; do
      sleep 0.5
    done
  done

  local rc=0 i
  for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || {
      warn "parallel job '${names[$i]}' failed (rc=$?)"
      rc=1
    }
  done
  return $rc
}

# ---------------------------------------------------------------------------
# Wildcard detection
# ---------------------------------------------------------------------------
is_wildcard_domain() {
  local domain="$1"
  local random1="doo-wc-$(head -c 8 /dev/urandom | xxd -p 2>/dev/null || echo $RANDOM).$domain"
  local random2="doo-wc-$(head -c 8 /dev/urandom | xxd -p 2>/dev/null || echo $RANDOM$RANDOM).$domain"
  local random3="doo-wc-$(head -c 8 /dev/urandom | xxd -p 2>/dev/null || echo $RANDOM$RANDOM$RANDOM).$domain"

  local r1 r2 r3
  r1="$(dig +short A "$random1" 2>/dev/null | head -1)"
  r2="$(dig +short A "$random2" 2>/dev/null | head -1)"
  r3="$(dig +short A "$random3" 2>/dev/null | head -1)"

  if [ -n "$r1" ] && [ -n "$r2" ] && [ -n "$r3" ]; then
    if [ "$r1" = "$r2" ] || [ "$r1" = "$r3" ] || [ "$r2" = "$r3" ]; then
      echo "$r1"
      return 0
    fi
  fi
  return 1
}

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------
validate_domain() {
  local d="$1"
  [[ "$d" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ ]] && return 0
  return 1
}

validate_ip() {
  local ip="$1"
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && return 0
  return 1
}
