#!/usr/bin/env bash
# Module 12: HTTP probing — live host detection with enhanced data
run() {
  local hx
  hx="$(httpx_bin 2>/dev/null)" || hx=""
  if [ -z "$hx" ]; then warn "httpx not installed, skipping"; return 0; fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi

  info "probing $(count_lines "$DATA/all_subs.txt") hosts for HTTP/HTTPS"

  # full probe with tech, status, title, content-length, content-type, redirect
  "$hx" -l "$DATA/all_subs.txt" \
    -status-code -title -tech-detect -content-length -content-type \
    -follow-redirects -silent \
    -threads "${THREADS:-50}" -timeout 15 \
    -o "$SDIR/live_full.txt" 2>>"$LOGFILE"

  # extract just URLs
  awk '{print $1}' "$SDIR/live_full.txt" 2>/dev/null \
    | grep -E '^https?://' | sort -u > "$DATA/live_hosts.txt"

  cp "$SDIR/live_full.txt" "$DATA/live.txt" 2>/dev/null

  # separate by status code
  grep '\[2[0-9][0-9]\]' "$SDIR/live_full.txt" > "$SDIR/live_2xx.txt" 2>/dev/null
  grep '\[3[0-9][0-9]\]' "$SDIR/live_full.txt" > "$SDIR/live_3xx.txt" 2>/dev/null
  grep '\[4[0-9][0-9]\]' "$SDIR/live_full.txt" > "$SDIR/live_4xx.txt" 2>/dev/null
  grep '\[5[0-9][0-9]\]' "$SDIR/live_full.txt" > "$SDIR/live_5xx.txt" 2>/dev/null

  # probe for interesting response patterns
  if [ -s "$DATA/live_hosts.txt" ]; then
    # check for default/parking pages
    "$hx" -l "$DATA/live_hosts.txt" \
      -match-string "default web page\|it works\|coming soon\|under construction\|parked\|this domain" \
      -silent -o "$SDIR/default_pages.txt" 2>>"$LOGFILE"
    [ -s "$SDIR/default_pages.txt" ] && {
      cp "$SDIR/default_pages.txt" "$DATA/default_pages.txt"
      info "default/parking pages: $(count_lines "$SDIR/default_pages.txt")"
    }
  fi

  ok "live hosts: $(count_lines "$DATA/live_hosts.txt") (2xx: $(count_lines "$SDIR/live_2xx.txt"), 3xx: $(count_lines "$SDIR/live_3xx.txt"), 4xx: $(count_lines "$SDIR/live_4xx.txt"), 5xx: $(count_lines "$SDIR/live_5xx.txt"))"
}
