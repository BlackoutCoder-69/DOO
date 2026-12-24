#!/usr/bin/env bash
# Module 06: Technology fingerprinting (httpx + whatweb)
run() {
  local fp_dir="$SDIR"
  local found=0

  # --- httpx tech detection (runs on all subs) ---
  local hx
  hx="$(httpx_bin 2>/dev/null)" || hx=""
  if [ -n "$hx" ] && [ -s "$DATA/all_subs.txt" ]; then
    info "fingerprint: httpx tech-detect on $(count_lines "$DATA/all_subs.txt") hosts"
    "$hx" -l "$DATA/all_subs.txt" -tech-detect -status-code -title -silent \
      -follow-redirects -timeout 15 -threads "${THREADS:-50}" \
      -o "$fp_dir/httpx_tech.txt" 2>>"$LOGFILE"

    # extract unique technologies
    grep -oP '\[.*?\]' "$fp_dir/httpx_tech.txt" 2>/dev/null \
      | tr ',' '\n' | sed 's/\[//;s/\]//' | sort | uniq -c | sort -rn \
      > "$fp_dir/tech_summary.txt"

    cp "$fp_dir/tech_summary.txt" "$DATA/tech_summary.txt" 2>/dev/null
    found=1
    ok "httpx tech-detect: $(count_lines "$fp_dir/httpx_tech.txt") hosts fingerprinted"
  fi

  # --- whatweb on main target ---
  if have whatweb; then
    info "fingerprint: whatweb on $TARGET"
    whatweb -a 3 "http://$TARGET" > "$fp_dir/whatweb_http.txt" 2>>"$LOGFILE"
    whatweb -a 3 "https://$TARGET" > "$fp_dir/whatweb_https.txt" 2>>"$LOGFILE"
    cat "$fp_dir/whatweb_http.txt" "$fp_dir/whatweb_https.txt" > "$fp_dir/whatweb.txt"
    found=1
    ok "whatweb: done"
  fi

  # --- extract server headers ---
  if have curl; then
    curl -sI --max-time 15 "https://$TARGET" > "$fp_dir/headers_https.txt" 2>/dev/null
    curl -sI --max-time 15 "http://$TARGET" > "$fp_dir/headers_http.txt" 2>/dev/null

    # extract interesting headers
    {
      grep -iE '^(server|x-powered-by|x-aspnet|x-generator|x-drupal|x-varnish|via|x-cdn|cf-ray|x-amz|x-cache):' \
        "$fp_dir/headers_https.txt" "$fp_dir/headers_http.txt" 2>/dev/null | sort -u
    } > "$DATA/interesting_headers.txt"
    found=1
  fi

  if [ "$found" -eq 0 ]; then
    warn "no fingerprinting tools available"
  fi
}
