#!/usr/bin/env bash
# Module 08: Subdomain takeover check — subjack (engine A)
run() {
  local sj="${SUBJACK_BIN:-$HOME/go/bin/subjack}"
  if [ ! -x "$sj" ]; then
    if have subjack; then sj="subjack"; else
      warn "takeover module A not found"
      return 0
    fi
  fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi

  info "takeover check A: multi-vector scan on $(count_lines "$DATA/all_subs.txt") subs"
  "$sj" -w "$DATA/all_subs.txt" \
        -a -ns -ar -axfr -mail -srv -ssl \
        -t "${THREADS:-50}" -timeout 30 \
        -o "$SDIR/subjack.json" \
        2>>"$LOGFILE"

  if [ -f "$SDIR/subjack.json" ] && [ -s "$SDIR/subjack.json" ]; then
    local hits
    hits=$(python3 -c "import json; print(len(json.load(open('$SDIR/subjack.json'))))" 2>/dev/null || echo 0)
    ok "takeover check A: $hits findings"
  else
    warn "takeover check A produced no output; writing empty result"
    echo '[]' > "$SDIR/subjack.json"
  fi
}
