#!/usr/bin/env bash
# Module 09: Subdomain takeover check — dnsReaper (engine B)
run() {
  local d="${DNSREAPER_DIR:-$HOME/tools/dnsReaper}"
  if [ ! -f "$d/main.py" ]; then
    warn "takeover module B not found"
    return 0
  fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi

  local py
  if [ -x "$d/venv/bin/python" ]; then
    py="$d/venv/bin/python"
  elif have python3; then
    py="$(command -v python3)"
    warn "takeover module B venv not found; using system python3"
  else
    warn "python3 not found; skipping dnsReaper"
    return 0
  fi

  info "takeover check B: scanning $(count_lines "$DATA/all_subs.txt") subdomains"

  local out_csv="$SDIR/dnsreaper.csv"
  local out_log="$SDIR/dnsreaper.log"

  (
    cd "$d" && \
    "$py" main.py file \
      --filename "$DATA/all_subs.txt" \
      --out "$out_csv" \
      --out-format csv \
      --parallelism 30
  ) >"$out_log" 2>&1

  if [ -f "$out_csv" ]; then
    local hits
    hits=$(( $(wc -l < "$out_csv") - 1 ))
    [ "$hits" -lt 0 ] && hits=0
    ok "takeover check B: $hits findings"
  else
    warn "takeover check B produced no output"
    printf 'domain,signature,info,confidence\n' > "$out_csv"
  fi
}
