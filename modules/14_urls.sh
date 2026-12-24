#!/usr/bin/env bash
# Module 14: URL collection — multi-source (gau, waybackurls, katana)
run() {
  local url_dir="$SDIR"
  local -a sources=()

  # --- Source 1: gau (passive URL collection) ---
  if have gau; then
    info "url source: gau"
    timeout "${TIMEOUT_LONG:-900}" bash -c "echo '$TARGET' | gau --threads 10 --subs" \
      >"$url_dir/gau.txt" 2>>"$LOGFILE" \
      && { sources+=("gau"); ok "gau: $(count_lines "$url_dir/gau.txt") urls"; } \
      || warn "gau failed"
  else
    : > "$url_dir/gau.txt"
  fi

  # --- Source 2: waybackurls ---
  if have waybackurls; then
    info "url source: waybackurls"
    timeout "${TIMEOUT_MEDIUM:-300}" bash -c "echo '$TARGET' | waybackurls" \
      >"$url_dir/wayback.txt" 2>>"$LOGFILE" \
      && { sources+=("waybackurls"); ok "waybackurls: $(count_lines "$url_dir/wayback.txt") urls"; } \
      || warn "waybackurls failed"
  else
    : > "$url_dir/wayback.txt"
  fi

  # --- Source 3: katana (web crawler) ---
  if have katana && [ -s "$DATA/live_hosts.txt" ]; then
    info "url source: katana (crawler)"
    local crawl_targets="$url_dir/crawl_targets.txt"
    head -n 50 "$DATA/live_hosts.txt" > "$crawl_targets"
    katana -list "$crawl_targets" \
      -depth 3 -js-crawl -known-files all \
      -silent -concurrency 10 \
      -o "$url_dir/katana.txt" 2>>"$LOGFILE" \
      && { sources+=("katana"); ok "katana: $(count_lines "$url_dir/katana.txt") urls"; } \
      || warn "katana failed"
  else
    : > "$url_dir/katana.txt"
  fi

  # --- Source 4: hakrawler (fallback crawler) ---
  if have hakrawler && [ -s "$DATA/live_hosts.txt" ] && [ ${#sources[@]} -lt 3 ]; then
    info "url source: hakrawler"
    head -n 20 "$DATA/live_hosts.txt" | hakrawler -d 2 -t 10 \
      > "$url_dir/hakrawler.txt" 2>>"$LOGFILE" \
      && { sources+=("hakrawler"); ok "hakrawler: $(count_lines "$url_dir/hakrawler.txt") urls"; } \
      || warn "hakrawler failed"
  else
    : > "$url_dir/hakrawler.txt"
  fi

  # --- Merge all ---
  cat "$url_dir"/{gau,wayback,katana,hakrawler}.txt 2>/dev/null | sort -u > "$DATA/urls.txt"

  # extract parameterized URLs
  grep '=' "$DATA/urls.txt" 2>/dev/null | sort -u > "$DATA/urls_params.txt"

  # extract JS files
  grep -iE '\.js(\?|$)' "$DATA/urls.txt" 2>/dev/null | sort -u > "$DATA/urls_js.txt"

  # extract API endpoints
  grep -iE '/api/|/v[0-9]+/|/graphql|/rest/' "$DATA/urls.txt" 2>/dev/null | sort -u > "$DATA/urls_api.txt"

  # extract potentially interesting files
  grep -iE '\.(json|xml|yaml|yml|conf|config|env|bak|old|sql|zip|tar|gz|log|txt|csv|xlsx)(\?|$)' \
    "$DATA/urls.txt" 2>/dev/null | sort -u > "$DATA/urls_interesting.txt"

  ok "urls: $(count_lines "$DATA/urls.txt") total from ${#sources[@]} sources"
  ok "  params: $(count_lines "$DATA/urls_params.txt"), js: $(count_lines "$DATA/urls_js.txt"), api: $(count_lines "$DATA/urls_api.txt"), interesting files: $(count_lines "$DATA/urls_interesting.txt")"
}
