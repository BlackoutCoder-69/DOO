#!/usr/bin/env bash
# Module 16: Port scanning — main target + live subdomains
run() {
  if ! have nmap; then warn "nmap not installed, skipping"; return 0; fi

  local port_dir="$SDIR"
  local nmap_ports="${NMAP_PORTS:---top-ports 1000}"

  # --- Scan main target ---
  info "port scan: main target ($TARGET)"
  nmap -sV -sC -Pn $nmap_ports "$TARGET" \
    -oN "$port_dir/nmap_main.txt" \
    -oX "$port_dir/nmap_main.xml" \
    >/dev/null 2>>"$LOGFILE" \
    && ok "port scan (main): done" || warn "port scan (main) failed"

  grep -E "^[0-9]+/tcp" "$port_dir/nmap_main.txt" 2>/dev/null > "$DATA/open_ports.txt"

  # --- Scan live subdomains ---
  if [ "${NMAP_SCAN_SUBS:-1}" -eq 1 ] && [ -s "$DATA/unique_ips.txt" ]; then
    local max_hosts="${NMAP_MAX_HOSTS:-25}"
    local ip_count
    ip_count="$(count_lines "$DATA/unique_ips.txt")"

    if [ "$ip_count" -gt "$max_hosts" ]; then
      head -n "$max_hosts" "$DATA/unique_ips.txt" > "$port_dir/scan_ips.txt"
      info "port scan: limiting to $max_hosts of $ip_count unique IPs"
    else
      cp "$DATA/unique_ips.txt" "$port_dir/scan_ips.txt"
    fi

    info "port scan: $(count_lines "$port_dir/scan_ips.txt") subdomain IPs"
    nmap -sV -Pn --top-ports 100 -iL "$port_dir/scan_ips.txt" \
      -oN "$port_dir/nmap_subs.txt" \
      -oX "$port_dir/nmap_subs.xml" \
      >/dev/null 2>>"$LOGFILE" \
      && ok "port scan (subs): done" || warn "port scan (subs) failed"

    # merge results
    grep -E "^[0-9]+/tcp" "$port_dir/nmap_subs.txt" 2>/dev/null >> "$DATA/open_ports.txt"
    sort -u "$DATA/open_ports.txt" -o "$DATA/open_ports.txt"
  fi

  # --- extract service summary ---
  if [ -s "$DATA/open_ports.txt" ]; then
    awk -F/ '{print $1}' "$DATA/open_ports.txt" | sort -un > "$DATA/open_port_numbers.txt"

    # identify interesting services
    grep -iE 'http|ssl|tls|ftp|ssh|smtp|mysql|postgres|mssql|redis|mongo|elastic|vnc|rdp|telnet|ldap|smb|rpc' \
      "$DATA/open_ports.txt" > "$DATA/interesting_services.txt" 2>/dev/null

    ok "total open ports: $(count_lines "$DATA/open_ports.txt") (interesting: $(count_lines "$DATA/interesting_services.txt"))"
  fi
}
