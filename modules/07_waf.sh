#!/usr/bin/env bash
# Module 07: WAF/CDN detection
run() {
  local waf_dir="$SDIR"
  : > "$waf_dir/waf_results.txt"

  # --- wafw00f ---
  if have wafw00f; then
    info "WAF detection: wafw00f on $TARGET"
    wafw00f "https://$TARGET" -o "$waf_dir/wafw00f.txt" 2>>"$LOGFILE" \
      || wafw00f "http://$TARGET" -o "$waf_dir/wafw00f.txt" 2>>"$LOGFILE"
    if [ -s "$waf_dir/wafw00f.txt" ]; then
      cp "$waf_dir/wafw00f.txt" "$DATA/waf_results.txt"
      ok "WAF detection: done"
    fi
  fi

  # --- header-based CDN/WAF detection ---
  if have curl; then
    info "WAF detection: header analysis"
    local headers
    headers="$(curl -sI --max-time 15 "https://$TARGET" 2>/dev/null)"
    [ -z "$headers" ] && headers="$(curl -sI --max-time 15 "http://$TARGET" 2>/dev/null)"

    local detected=""
    # Cloudflare
    if echo "$headers" | grep -qi 'cf-ray\|cloudflare'; then
      detected="Cloudflare"
    # Akamai
    elif echo "$headers" | grep -qi 'x-akamai\|akamai'; then
      detected="Akamai"
    # AWS CloudFront
    elif echo "$headers" | grep -qi 'x-amz-cf-id\|cloudfront'; then
      detected="AWS CloudFront"
    # Fastly
    elif echo "$headers" | grep -qi 'x-fastly\|fastly'; then
      detected="Fastly"
    # Sucuri
    elif echo "$headers" | grep -qi 'x-sucuri\|sucuri'; then
      detected="Sucuri WAF"
    # Imperva/Incapsula
    elif echo "$headers" | grep -qi 'x-iinfo\|incap_ses\|visid_incap'; then
      detected="Imperva/Incapsula"
    # F5 BIG-IP
    elif echo "$headers" | grep -qi 'bigip\|big-ip\|f5'; then
      detected="F5 BIG-IP"
    # ModSecurity
    elif echo "$headers" | grep -qi 'mod_security\|modsecurity'; then
      detected="ModSecurity"
    # Varnish
    elif echo "$headers" | grep -qi 'x-varnish\|via.*varnish'; then
      detected="Varnish Cache"
    fi

    if [ -n "$detected" ]; then
      echo "$TARGET: $detected" >> "$waf_dir/waf_results.txt"
      ok "WAF/CDN detected: $detected"
    else
      echo "$TARGET: none detected" >> "$waf_dir/waf_results.txt"
      info "no WAF/CDN detected via headers"
    fi
  fi

  # --- check live hosts if available ---
  if [ -s "$DATA/live_hosts.txt" ] && have curl; then
    info "WAF detection: checking top live hosts"
    local count=0
    while IFS= read -r url; do
      [ -z "$url" ] && continue
      [ $count -ge 20 ] && break
      local host_headers
      host_headers="$(curl -sI --max-time 10 "$url" 2>/dev/null | head -20)"
      local waf_name=""
      if echo "$host_headers" | grep -qi 'cf-ray'; then waf_name="Cloudflare"
      elif echo "$host_headers" | grep -qi 'x-amz-cf-id'; then waf_name="CloudFront"
      elif echo "$host_headers" | grep -qi 'x-sucuri'; then waf_name="Sucuri"
      fi
      [ -n "$waf_name" ] && echo "$url: $waf_name" >> "$waf_dir/waf_results.txt"
      count=$((count + 1))
    done < "$DATA/live_hosts.txt"
  fi

  cp "$waf_dir/waf_results.txt" "$DATA/waf_results.txt" 2>/dev/null
  ok "WAF/CDN scan complete"
}
