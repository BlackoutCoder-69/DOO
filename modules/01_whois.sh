#!/usr/bin/env bash
# Module 01: WHOIS lookup + registrar info extraction
run() {
  local f="$SDIR/whois.txt"
  if ! have whois; then warn "whois not installed, skipping"; return 0; fi

  whois "$TARGET" >"$f" 2>>"$LOGFILE"

  # extract key fields
  grep -i -E "creat|registered|expir|registrar|updated|name.?server|org|country|state|city|dnssec" "$f" 2>/dev/null \
    | sed 's/^[[:space:]]*//' | sort -u > "$DATA/whois_summary.txt"

  # extract registrar
  grep -i "registrar" "$f" 2>/dev/null | head -3 > "$DATA/whois_registrar.txt"

  # extract nameservers
  grep -i "name.server" "$f" 2>/dev/null | awk -F: '{print $2}' | tr -d ' ' | tr 'A-Z' 'a-z' | sort -u > "$DATA/whois_nameservers.txt"

  # extract dates
  grep -i -E "creat|expir|updated" "$f" 2>/dev/null | sort -u > "$DATA/whois_dates.txt"

  ok "whois complete ($(count_lines "$DATA/whois_summary.txt") key fields)"
}
