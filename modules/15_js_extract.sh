#!/usr/bin/env bash
# Module 15: JavaScript endpoint extraction
run() {
  local js_dir="$SDIR"
  local js_urls="$DATA/urls_js.txt"

  if [ ! -s "$js_urls" ]; then
    # try to find JS from live hosts
    if [ -s "$DATA/live_hosts.txt" ] && have curl; then
      info "js-extract: no JS URLs found, scraping from live hosts"
      : > "$js_urls"
      local count=0
      while IFS= read -r url; do
        [ -z "$url" ] && continue
        [ $count -ge 30 ] && break
        curl -sL --max-time 15 "$url" 2>/dev/null \
          | grep -oP '(?:src|href)=["\x27]([^"\x27]*\.js[^"\x27]*)["\x27]' \
          | sed "s/src=//;s/href=//;s/[\"']//g" \
          | while IFS= read -r js; do
              case "$js" in
                http*) echo "$js" ;;
                //*) echo "https:$js" ;;
                /*) echo "${url%/}$js" ;;
              esac
            done >> "$js_urls"
        count=$((count + 1))
      done < "$DATA/live_hosts.txt"
      sort -u "$js_urls" -o "$js_urls"
    fi
  fi

  if [ ! -s "$js_urls" ]; then warn "no JS files to analyze"; return 0; fi
  if ! have curl; then warn "curl required for JS extraction"; return 0; fi

  info "js-extract: analyzing $(count_lines "$js_urls") JS files"

  : > "$js_dir/endpoints.txt"
  : > "$js_dir/secrets.txt"
  : > "$js_dir/api_paths.txt"

  local processed=0 max_js=100
  while IFS= read -r js_url; do
    [ -z "$js_url" ] && continue
    [ $processed -ge $max_js ] && break

    local content
    content="$(curl -sL --max-time 20 "$js_url" 2>/dev/null)"
    [ -z "$content" ] && continue

    # extract API paths
    echo "$content" | grep -oP '["'"'"'](/api/[^"'"'"'\s]+)["'"'"']' \
      | tr -d "\"'" >> "$js_dir/api_paths.txt"

    # extract full URLs
    echo "$content" | grep -oP 'https?://[a-zA-Z0-9._/-]+' \
      >> "$js_dir/endpoints.txt"

    # extract relative paths that look like API endpoints
    echo "$content" | grep -oP '["'"'"'](/[a-zA-Z0-9_/-]{3,})["'"'"']' \
      | tr -d "\"'" | grep -vE '\.(js|css|png|jpg|svg|gif|ico|woff|ttf)$' \
      >> "$js_dir/api_paths.txt"

    # check for secrets/keys patterns
    echo "$content" | grep -oiE \
      '(api[_-]?key|api[_-]?secret|access[_-]?key|auth[_-]?token|bearer|password|secret|private[_-]?key)[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"']{8,}["'"'"']' \
      | while IFS= read -r match; do
          echo "$js_url: $match" >> "$js_dir/secrets.txt"
        done

    processed=$((processed + 1))
  done < "$js_urls"

  sort -u "$js_dir/endpoints.txt" -o "$js_dir/endpoints.txt"
  sort -u "$js_dir/api_paths.txt" -o "$js_dir/api_paths.txt"
  sort -u "$js_dir/secrets.txt" -o "$js_dir/secrets.txt"

  cp "$js_dir/endpoints.txt" "$DATA/js_endpoints.txt" 2>/dev/null
  cp "$js_dir/api_paths.txt" "$DATA/js_api_paths.txt" 2>/dev/null
  cp "$js_dir/secrets.txt" "$DATA/js_secrets.txt" 2>/dev/null

  ok "js-extract: $(count_lines "$js_dir/endpoints.txt") endpoints, $(count_lines "$js_dir/api_paths.txt") api paths"
  [ -s "$js_dir/secrets.txt" ] && warn "POTENTIAL SECRETS FOUND: $(count_lines "$js_dir/secrets.txt") matches (review js_secrets.txt)"
}
