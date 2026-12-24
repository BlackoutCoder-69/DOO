#!/usr/bin/env bash
# Module 03: Multi-source subdomain enumeration (8+ sources)
run() {
  local sub_dir="$SDIR"
  local -a sources=()

  # --- Source 1: subfinder (passive) ---
  if have subfinder; then
    info "subdomain source: subfinder"
    subfinder -d "$TARGET" -all -silent -o "$sub_dir/subfinder.txt" 2>>"$LOGFILE" \
      && { sources+=("subfinder"); ok "subfinder: $(count_lines "$sub_dir/subfinder.txt") subs"; } \
      || warn "subfinder failed"
  else
    : > "$sub_dir/subfinder.txt"
  fi

  # --- Source 2: amass (passive) ---
  if have amass; then
    info "subdomain source: amass"
    timeout "${TIMEOUT_LONG:-900}" amass enum -passive -d "$TARGET" -o "$sub_dir/amass_raw.txt" 2>>"$LOGFILE"
    grep -oE "[a-zA-Z0-9._-]+\.${TARGET//./\\.}" "$sub_dir/amass_raw.txt" 2>/dev/null \
      | sort -u > "$sub_dir/amass_subs.txt"
    sources+=("amass")
    ok "amass: $(count_lines "$sub_dir/amass_subs.txt") subs"
  else
    : > "$sub_dir/amass_subs.txt"
  fi

  # --- Source 3: crt.sh (certificate transparency) ---
  if have curl && have jq; then
    info "subdomain source: crt.sh"
    curl -s --max-time "${TIMEOUT_SHORT:-60}" "https://crt.sh/?q=%25.${TARGET}&output=json" \
      | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' | sort -u > "$sub_dir/crtsh.txt"
    sources+=("crt.sh")
    ok "crt.sh: $(count_lines "$sub_dir/crtsh.txt") names"
  else
    : > "$sub_dir/crtsh.txt"
  fi

  # --- Source 4: SecurityTrails API ---
  if [ -n "${SECURITYTRAILS_API_KEY:-}" ] && have curl && have jq; then
    info "subdomain source: SecurityTrails API"
    curl -s --max-time "${TIMEOUT_SHORT:-60}" \
      -H "APIKEY: $SECURITYTRAILS_API_KEY" \
      "https://api.securitytrails.com/v1/domain/$TARGET/subdomains" \
      | jq -r '.subdomains[]?' 2>/dev/null \
      | sed "s/$/.${TARGET}/" | sort -u > "$sub_dir/securitytrails.txt"
    sources+=("securitytrails")
    ok "SecurityTrails: $(count_lines "$sub_dir/securitytrails.txt") subs"
  else
    : > "$sub_dir/securitytrails.txt"
  fi

  # --- Source 5: VirusTotal API ---
  if [ -n "${VIRUSTOTAL_API_KEY:-}" ] && have curl && have jq; then
    info "subdomain source: VirusTotal API"
    curl -s --max-time "${TIMEOUT_SHORT:-60}" \
      -H "x-apikey: $VIRUSTOTAL_API_KEY" \
      "https://www.virustotal.com/api/v3/domains/$TARGET/subdomains?limit=200" \
      | jq -r '.data[].id' 2>/dev/null | sort -u > "$sub_dir/virustotal.txt"
    sources+=("virustotal")
    ok "VirusTotal: $(count_lines "$sub_dir/virustotal.txt") subs"
  else
    : > "$sub_dir/virustotal.txt"
  fi

  # --- Source 6: Shodan API ---
  if [ -n "${SHODAN_API_KEY:-}" ] && have curl && have jq; then
    info "subdomain source: Shodan API"
    curl -s --max-time "${TIMEOUT_SHORT:-60}" \
      "https://api.shodan.io/dns/domain/$TARGET?key=$SHODAN_API_KEY" \
      | jq -r '.subdomains[]?' 2>/dev/null \
      | sed "s/$/.${TARGET}/" | sort -u > "$sub_dir/shodan.txt"
    sources+=("shodan")
    ok "Shodan: $(count_lines "$sub_dir/shodan.txt") subs"
  else
    : > "$sub_dir/shodan.txt"
  fi

  # --- Source 7: Chaos (ProjectDiscovery) ---
  if [ -n "${CHAOS_API_KEY:-}" ] && have curl && have jq; then
    info "subdomain source: Chaos"
    curl -s --max-time "${TIMEOUT_SHORT:-60}" \
      -H "Authorization: $CHAOS_API_KEY" \
      "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
      | jq -r '.subdomains[]?' 2>/dev/null \
      | sed "s/$/.${TARGET}/" | sort -u > "$sub_dir/chaos.txt"
    sources+=("chaos")
    ok "Chaos: $(count_lines "$sub_dir/chaos.txt") subs"
  else
    : > "$sub_dir/chaos.txt"
  fi

  # --- Source 8: github-subdomains ---
  if have github-subdomains && [ -n "${GITHUB_TOKEN:-}" ]; then
    info "subdomain source: github-subdomains"
    github-subdomains -d "$TARGET" -t "$GITHUB_TOKEN" -o "$sub_dir/github_subs.txt" 2>>"$LOGFILE" \
      && { sources+=("github"); ok "github-subdomains: $(count_lines "$sub_dir/github_subs.txt") subs"; } \
      || warn "github-subdomains failed"
  else
    : > "$sub_dir/github_subs.txt"
  fi

  # --- Source 9: DNS brute-force (shuffledns/puredns) ---
  if [ -n "${WORDLIST:-}" ] && [ -f "${WORDLIST:-}" ]; then
    if have shuffledns; then
      info "subdomain source: brute-force (shuffledns)"
      shuffledns -d "$TARGET" -w "$WORDLIST" -r <(echo "${RESOLVERS:-8.8.8.8}" | tr ',' '\n') \
        -o "$sub_dir/bruteforce.txt" 2>>"$LOGFILE" \
        && { sources+=("bruteforce"); ok "brute-force: $(count_lines "$sub_dir/bruteforce.txt") subs"; } \
        || warn "brute-force failed"
    elif have puredns; then
      info "subdomain source: brute-force (puredns)"
      puredns bruteforce "$WORDLIST" "$TARGET" \
        -r <(echo "${RESOLVERS:-8.8.8.8}" | tr ',' '\n') \
        --write "$sub_dir/bruteforce.txt" 2>>"$LOGFILE" \
        && { sources+=("bruteforce"); ok "brute-force: $(count_lines "$sub_dir/bruteforce.txt") subs"; } \
        || warn "brute-force failed"
    fi
  else
    : > "$sub_dir/bruteforce.txt"
  fi

  # --- Merge all sources ---
  cat "$sub_dir"/{subfinder,amass_subs,crtsh,securitytrails,virustotal,shodan,chaos,github_subs,bruteforce}.txt 2>/dev/null \
    | sed 's/\*\.//g' | tr 'A-Z' 'a-z' \
    | grep -E "\.${TARGET//./\\.}$" \
    | grep -v '^$' | sort -u > "$DATA/all_subs_raw.txt"

  echo "$TARGET" >> "$DATA/all_subs_raw.txt"
  sort -u "$DATA/all_subs_raw.txt" -o "$DATA/all_subs_raw.txt"

  # pre-wildcard copy (wildcard module will filter to all_subs.txt)
  cp "$DATA/all_subs_raw.txt" "$DATA/all_subs.txt"

  # write source stats
  {
    echo "# Subdomain enumeration sources"
    echo "# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# Sources used: ${sources[*]:-none}"
    echo "# Total raw subdomains: $(count_lines "$DATA/all_subs_raw.txt")"
    for src_file in "$sub_dir"/*.txt; do
      local fname
      fname="$(basename "$src_file" .txt)"
      echo "$fname: $(count_lines "$src_file")"
    done
  } > "$sub_dir/source_stats.txt"

  ok "merged subdomains: $(count_lines "$DATA/all_subs_raw.txt") from ${#sources[@]} sources -> data/all_subs_raw.txt"
}
