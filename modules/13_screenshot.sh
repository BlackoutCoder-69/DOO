#!/usr/bin/env bash
# Module 13: Screenshot capture of live hosts
run() {
  if [ ! -s "$DATA/live_hosts.txt" ]; then warn "no live hosts to screenshot"; return 0; fi

  local ss_dir="$SDIR/screenshots"
  mkdir -p "$ss_dir"

  local max="${MAX_SCREENSHOTS:-200}"
  local host_count
  host_count="$(count_lines "$DATA/live_hosts.txt")"

  # limit to max
  if [ "$host_count" -gt "$max" ]; then
    head -n "$max" "$DATA/live_hosts.txt" > "$SDIR/screenshot_targets.txt"
    info "screenshot: limiting to $max of $host_count hosts"
  else
    cp "$DATA/live_hosts.txt" "$SDIR/screenshot_targets.txt"
  fi

  # --- gowitness ---
  if have gowitness; then
    info "screenshot: gowitness on $(count_lines "$SDIR/screenshot_targets.txt") hosts"
    gowitness file -f "$SDIR/screenshot_targets.txt" \
      --screenshot-path "$ss_dir" \
      --threads "${SCREENSHOT_THREADS:-8}" \
      --timeout 20 \
      2>>"$LOGFILE"
    local ss_count
    ss_count="$(find "$ss_dir" -name '*.png' 2>/dev/null | wc -l)"
    ok "screenshots: $ss_count captured -> $ss_dir/"
    return 0
  fi

  # --- aquatone fallback ---
  if have aquatone; then
    info "screenshot: aquatone"
    cat "$SDIR/screenshot_targets.txt" | aquatone \
      -out "$ss_dir" \
      -threads "${SCREENSHOT_THREADS:-8}" \
      -screenshot-timeout 20000 \
      2>>"$LOGFILE"
    ok "screenshots: aquatone done -> $ss_dir/"
    return 0
  fi

  # --- curl fallback: grab HTML titles as text "screenshots" ---
  info "screenshot: no screenshot tool found; capturing page titles"
  : > "$SDIR/page_titles.txt"
  while IFS= read -r url; do
    [ -z "$url" ] && continue
    local title
    title="$(curl -sL --max-time 10 "$url" 2>/dev/null \
      | grep -ioP '(?<=<title>).*?(?=</title>)' | head -1)"
    echo "$url | ${title:-[no title]}" >> "$SDIR/page_titles.txt"
  done < "$SDIR/screenshot_targets.txt"
  cp "$SDIR/page_titles.txt" "$DATA/page_titles.txt"
  warn "no screenshot tool (gowitness/aquatone); captured $(count_lines "$SDIR/page_titles.txt") page titles instead"
}
