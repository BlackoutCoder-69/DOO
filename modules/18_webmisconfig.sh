#!/usr/bin/env bash
# Module 18: Web misconfiguration scanning (nikto + custom checks)
run() {
  local web_dir="$SDIR"

  # --- nikto on main target ---
  if have nikto; then
    info "web misconfig: nikto on $TARGET"
    nikto -h "https://$TARGET" -output "$web_dir/nikto.txt" -Format txt >/dev/null 2>>"$LOGFILE" \
      || nikto -h "http://$TARGET" -output "$web_dir/nikto.txt" -Format txt >/dev/null 2>>"$LOGFILE" \
      || warn "nikto failed"
    [ -s "$web_dir/nikto.txt" ] && ok "nikto: done"
  fi

  # --- custom checks with curl ---
  if have curl; then
    info "web misconfig: custom checks"
    local base_url="https://$TARGET"
    : > "$web_dir/custom_checks.txt"

    # security headers check
    local headers
    headers="$(curl -sI --max-time 15 "$base_url" 2>/dev/null)"
    {
      echo "# Security Headers Analysis — $TARGET"
      echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ)"
      echo

      local -a expected_headers=(
        "Strict-Transport-Security:HSTS"
        "Content-Security-Policy:CSP"
        "X-Content-Type-Options:X-CTO"
        "X-Frame-Options:XFO"
        "X-XSS-Protection:XSS-Protection"
        "Referrer-Policy:Referrer-Policy"
        "Permissions-Policy:Permissions-Policy"
      )

      for entry in "${expected_headers[@]}"; do
        local hdr="${entry%%:*}"
        local label="${entry#*:}"
        if echo "$headers" | grep -qi "^$hdr:"; then
          local val
          val="$(echo "$headers" | grep -i "^$hdr:" | head -1 | sed 's/^[^:]*: *//')"
          echo "OK   $label: $val"
        else
          echo "MISS $label: not set"
        fi
      done
    } > "$web_dir/security_headers.txt"
    cp "$web_dir/security_headers.txt" "$DATA/security_headers.txt"

    # common sensitive paths
    local -a sensitive_paths=(
      "/.env" "/.git/config" "/.git/HEAD" "/wp-config.php.bak"
      "/robots.txt" "/sitemap.xml" "/.well-known/security.txt"
      "/server-status" "/server-info" "/.htaccess"
      "/crossdomain.xml" "/clientaccesspolicy.xml"
      "/phpinfo.php" "/info.php" "/test.php"
      "/backup.zip" "/backup.tar.gz" "/db.sql"
      "/.DS_Store" "/web.config" "/elmah.axd"
      "/swagger-ui.html" "/api-docs" "/swagger.json"
      "/graphql" "/graphiql" "/.well-known/openid-configuration"
      "/actuator" "/actuator/health" "/actuator/env"
    )

    : > "$web_dir/sensitive_paths.txt"
    for path in "${sensitive_paths[@]}"; do
      local code
      code="$(curl -sL -o /dev/null -w '%{http_code}' --max-time 10 "${base_url}${path}" 2>/dev/null)"
      case "$code" in
        200|301|302|303)
          echo "[${code}] ${base_url}${path}" >> "$web_dir/sensitive_paths.txt"
          ;;
      esac
      rate_wait
    done

    if [ -s "$web_dir/sensitive_paths.txt" ]; then
      cp "$web_dir/sensitive_paths.txt" "$DATA/sensitive_paths.txt"
      warn "sensitive paths found: $(count_lines "$web_dir/sensitive_paths.txt")"
    else
      ok "no sensitive paths exposed"
    fi

    # CORS check
    local cors_resp
    cors_resp="$(curl -sI --max-time 10 -H "Origin: https://evil.com" "$base_url" 2>/dev/null)"
    if echo "$cors_resp" | grep -qi "access-control-allow-origin.*evil.com\|access-control-allow-origin.*\*"; then
      echo "CORS: permissive (allows arbitrary origins)" >> "$web_dir/custom_checks.txt"
      warn "CORS misconfiguration detected"
    fi

    cp "$web_dir/custom_checks.txt" "$DATA/web_misconfig_findings.txt" 2>/dev/null
  fi

  ok "web misconfig scan complete"
}
