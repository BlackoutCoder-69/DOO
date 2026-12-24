#!/usr/bin/env bash
# Module 05: DNS resolution — multi-record, multi-resolver
run() {
  if ! have dnsx; then warn "dnsx not installed, skipping resolve"; return 0; fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains to resolve"; return 0; fi

  local res_dir="$SDIR"

  # write resolvers file
  local resolver_file="$res_dir/resolvers.txt"
  echo "${RESOLVERS:-8.8.8.8,8.8.4.4,1.1.1.1}" | tr ',' '\n' > "$resolver_file"

  # A records
  dnsx -l "$DATA/all_subs.txt" -a -resp -silent \
    -r "$resolver_file" -t "${DNS_THREADS:-100}" \
    -o "$res_dir/resolved_a.txt" 2>>"$LOGFILE" \
    && ok "A records: $(count_lines "$res_dir/resolved_a.txt")" \
    || warn "resolve (A) had issues"

  # AAAA records
  dnsx -l "$DATA/all_subs.txt" -aaaa -resp -silent \
    -r "$resolver_file" -t "${DNS_THREADS:-100}" \
    -o "$res_dir/resolved_aaaa.txt" 2>>"$LOGFILE" \
    && ok "AAAA records: $(count_lines "$res_dir/resolved_aaaa.txt")" \
    || warn "resolve (AAAA) had issues"

  # CNAME records (critical for takeover detection)
  dnsx -l "$DATA/all_subs.txt" -cname -resp -silent \
    -r "$resolver_file" -t "${DNS_THREADS:-100}" \
    -o "$res_dir/cnames.txt" 2>>"$LOGFILE" \
    && ok "CNAMEs: $(count_lines "$res_dir/cnames.txt")" \
    || warn "resolve (CNAME) had issues"

  # MX records
  dnsx -l "$DATA/all_subs.txt" -mx -resp -silent \
    -r "$resolver_file" -t "${DNS_THREADS:-100}" \
    -o "$res_dir/mx_records.txt" 2>>"$LOGFILE" \
    && ok "MX records: $(count_lines "$res_dir/mx_records.txt")" \
    || warn "resolve (MX) had issues"

  # NS records
  dnsx -l "$DATA/all_subs.txt" -ns -resp -silent \
    -r "$resolver_file" -t "${DNS_THREADS:-100}" \
    -o "$res_dir/ns_records.txt" 2>>"$LOGFILE" \
    && ok "NS records: $(count_lines "$res_dir/ns_records.txt")" \
    || warn "resolve (NS) had issues"

  # copy key data
  cp "$res_dir/cnames.txt" "$DATA/cnames.txt" 2>/dev/null
  cp "$res_dir/resolved_a.txt" "$DATA/resolved.txt" 2>/dev/null
  cp "$res_dir/resolved_aaaa.txt" "$DATA/resolved_aaaa.txt" 2>/dev/null
  cp "$res_dir/mx_records.txt" "$DATA/mx_records.txt" 2>/dev/null
  cp "$res_dir/ns_records.txt" "$DATA/ns_records.txt" 2>/dev/null

  # extract unique IPs for port scanning
  awk '{print $NF}' "$res_dir/resolved_a.txt" 2>/dev/null \
    | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u > "$DATA/unique_ips.txt"
  ok "unique IPs: $(count_lines "$DATA/unique_ips.txt")"

  # detect dangling CNAMEs (pointing to non-resolving hosts)
  : > "$res_dir/dangling_cnames.txt"
  while IFS= read -r line; do
    local sub cname_target
    sub="$(echo "$line" | awk '{print $1}')"
    cname_target="$(echo "$line" | awk '{print $NF}' | sed 's/\.$//')"
    [ -z "$cname_target" ] && continue
    local resolved
    resolved="$(dig +short A "$cname_target" 2>/dev/null | head -1)"
    if [ -z "$resolved" ]; then
      echo "$sub -> $cname_target [DANGLING]" >> "$res_dir/dangling_cnames.txt"
    fi
  done < "$res_dir/cnames.txt" 2>/dev/null

  if [ -s "$res_dir/dangling_cnames.txt" ]; then
    cp "$res_dir/dangling_cnames.txt" "$DATA/dangling_cnames.txt"
    warn "dangling CNAMEs found: $(count_lines "$res_dir/dangling_cnames.txt") (potential takeover)"
  fi
}
