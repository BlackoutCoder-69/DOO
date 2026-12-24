#!/usr/bin/env bash
# Module 02: DNS records + zone transfer detection
run() {
  local dns_dir="$SDIR"

  if ! have dig; then warn "dig not installed, skipping DNS lookup"; return 0; fi

  # comprehensive record types
  local -a rtypes=(A AAAA MX TXT NS SOA CNAME SRV CAA PTR)
  for rt in "${rtypes[@]}"; do
    dig "$TARGET" "$rt" +noall +answer +nocmd > "$dns_dir/dig_${rt,,}.txt" 2>>"$LOGFILE"
  done

  # combined ANY query
  dig "$TARGET" ANY +noall +answer > "$dns_dir/dig_any.txt" 2>>"$LOGFILE"
  dig "$TARGET" +short > "$dns_dir/dig_short.txt" 2>>"$LOGFILE"
  cp "$dns_dir/dig_short.txt" "$DATA/dns_short.txt"

  # merge all records
  cat "$dns_dir"/dig_*.txt 2>/dev/null | sort -u > "$DATA/dns_all_records.txt"
  ok "dns lookup: $(count_lines "$DATA/dns_all_records.txt") records"

  # zone transfer attempt on each NS
  local ns_list=""
  ns_list="$(dig "$TARGET" NS +short 2>/dev/null | sed 's/\.$//')"
  if [ -n "$ns_list" ]; then
    : > "$dns_dir/axfr_results.txt"
    local axfr_found=0
    while IFS= read -r ns; do
      [ -z "$ns" ] && continue
      local result
      result="$(dig @"$ns" "$TARGET" AXFR +noall +answer 2>/dev/null)"
      if [ -n "$result" ] && [ "$(echo "$result" | wc -l)" -gt 1 ]; then
        echo "# AXFR from $ns" >> "$dns_dir/axfr_results.txt"
        echo "$result" >> "$dns_dir/axfr_results.txt"
        axfr_found=1
        warn "ZONE TRANSFER POSSIBLE from $ns"
      fi
    done <<< "$ns_list"
    if [ "$axfr_found" -eq 1 ]; then
      cp "$dns_dir/axfr_results.txt" "$DATA/axfr_results.txt"
      ok "zone transfer: VULNERABLE (see axfr_results.txt)"
    else
      ok "zone transfer: not permitted (good)"
    fi
  fi

  # DNS enum via dnsrecon
  if have dnsrecon; then
    dnsrecon -d "$TARGET" -c "$dns_dir/dnsrecon.csv" >"$dns_dir/dnsrecon.log" 2>>"$LOGFILE" \
      && ok "dns enum: done" || warn "dns enum failed"
  fi

  # SPF record analysis
  local spf
  spf="$(grep -i 'spf' "$dns_dir/dig_txt.txt" 2>/dev/null)"
  if [ -n "$spf" ]; then
    echo "$spf" > "$DATA/spf_record.txt"
    # check for overly permissive SPF
    if echo "$spf" | grep -q '+all'; then
      warn "SPF: overly permissive (+all found)"
      echo "WARN: SPF uses +all (overly permissive)" >> "$DATA/dns_findings.txt"
    fi
    if echo "$spf" | grep -q '~all'; then
      info "SPF: soft fail (~all) — could be tightened"
    fi
  fi

  # DMARC check
  local dmarc
  dmarc="$(dig "_dmarc.$TARGET" TXT +short 2>/dev/null)"
  if [ -n "$dmarc" ]; then
    echo "$dmarc" > "$DATA/dmarc_record.txt"
    ok "DMARC: found"
    if echo "$dmarc" | grep -q 'p=none'; then
      warn "DMARC policy is 'none' (monitoring only)"
      echo "WARN: DMARC policy=none" >> "$DATA/dns_findings.txt"
    fi
  else
    warn "DMARC: not found"
    echo "WARN: No DMARC record" >> "$DATA/dns_findings.txt"
  fi
}
