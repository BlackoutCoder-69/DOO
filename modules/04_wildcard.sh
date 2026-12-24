#!/usr/bin/env bash
# Module 04: Wildcard DNS detection + subdomain filtering
# Critical for accuracy — removes false positives from wildcard domains
run() {
  if ! have dig; then warn "dig not installed, skipping wildcard check"; return 0; fi
  if [ ! -s "$DATA/all_subs_raw.txt" ]; then warn "no subdomains to check"; return 0; fi

  local wc_dir="$SDIR"
  : > "$wc_dir/wildcard_domains.txt"
  : > "$wc_dir/wildcard_ips.txt"

  info "detecting wildcard DNS records..."

  # check the main domain
  local wc_ip
  if wc_ip="$(is_wildcard_domain "$TARGET")"; then
    echo "$TARGET $wc_ip" >> "$wc_dir/wildcard_domains.txt"
    echo "$wc_ip" >> "$wc_dir/wildcard_ips.txt"
    warn "wildcard detected: *.$TARGET -> $wc_ip"
  fi

  # check each unique parent domain in the subdomain list
  local -A checked=()
  while IFS= read -r sub; do
    [ -z "$sub" ] && continue
    # extract parent: foo.bar.example.com -> bar.example.com
    local parent
    parent="$(echo "$sub" | sed "s/^[^.]*\.//")"
    [ "$parent" = "$TARGET" ] && continue
    [ -n "${checked[$parent]+x}" ] && continue
    checked["$parent"]=1

    if wc_ip="$(is_wildcard_domain "$parent")"; then
      echo "$parent $wc_ip" >> "$wc_dir/wildcard_domains.txt"
      echo "$wc_ip" >> "$wc_dir/wildcard_ips.txt"
      warn "wildcard detected: *.$parent -> $wc_ip"
    fi
  done < "$DATA/all_subs_raw.txt"

  sort -u "$wc_dir/wildcard_ips.txt" -o "$wc_dir/wildcard_ips.txt"
  local wc_count
  wc_count="$(count_lines "$wc_dir/wildcard_domains.txt")"

  if [ "$wc_count" -gt 0 ]; then
    cp "$wc_dir/wildcard_domains.txt" "$DATA/wildcard_domains.txt"
    cp "$wc_dir/wildcard_ips.txt" "$DATA/wildcard_ips.txt"

    # filter: resolve each sub, remove those pointing to wildcard IPs
    info "filtering wildcard subdomains (this may take a moment)..."
    local raw_count filtered_count removed_count
    raw_count="$(count_lines "$DATA/all_subs_raw.txt")"

    if have dnsx; then
      # resolve all and filter out wildcard IPs
      dnsx -l "$DATA/all_subs_raw.txt" -a -resp-only -silent 2>/dev/null \
        | paste - - > "$wc_dir/resolve_check.txt" 2>/dev/null

      # build filtered list: keep subs whose A record is NOT a wildcard IP
      : > "$DATA/all_subs.txt"
      while IFS= read -r sub; do
        [ -z "$sub" ] && continue
        local resolved
        resolved="$(dig +short A "$sub" 2>/dev/null | head -1)"
        if [ -n "$resolved" ] && grep -qFx "$resolved" "$wc_dir/wildcard_ips.txt" 2>/dev/null; then
          echo "$sub" >> "$wc_dir/removed_wildcards.txt"
        else
          echo "$sub" >> "$DATA/all_subs.txt"
        fi
      done < "$DATA/all_subs_raw.txt"
    else
      # fallback: batch check with dig
      : > "$DATA/all_subs.txt"
      while IFS= read -r sub; do
        [ -z "$sub" ] && continue
        local resolved
        resolved="$(dig +short A "$sub" 2>/dev/null | head -1)"
        if [ -n "$resolved" ] && grep -qFx "$resolved" "$wc_dir/wildcard_ips.txt" 2>/dev/null; then
          echo "$sub" >> "$wc_dir/removed_wildcards.txt"
        else
          echo "$sub" >> "$DATA/all_subs.txt"
        fi
      done < "$DATA/all_subs_raw.txt"
    fi

    sort -u "$DATA/all_subs.txt" -o "$DATA/all_subs.txt"
    filtered_count="$(count_lines "$DATA/all_subs.txt")"
    removed_count="$(count_lines "$wc_dir/removed_wildcards.txt" 2>/dev/null)"

    ok "wildcard filter: $raw_count raw -> $filtered_count valid ($removed_count wildcard removed)"
  else
    cp "$DATA/all_subs_raw.txt" "$DATA/all_subs.txt"
    ok "wildcard: none detected, all $(count_lines "$DATA/all_subs.txt") subdomains kept"
  fi
}
