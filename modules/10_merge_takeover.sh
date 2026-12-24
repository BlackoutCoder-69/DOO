#!/usr/bin/env bash
# Module 10: Merge + cross-validate takeover findings from both engines + dangling CNAMEs
run() {
  local out="$SDIR/merged_candidates.tsv"
  : > "$out"
  printf 'subdomain\tvector\tprovider\tconfidence\tsource\tevidence\n' > "$out"

  local sj_dir dr_dir
  # find engine dirs dynamically
  for d in "$STAGES_DIR"/08_*/; do
    [ -f "$d/subjack.json" ] && sj_dir="$d"
  done
  for d in "$STAGES_DIR"/09_*/; do
    [ -f "$d/dnsreaper.csv" ] && dr_dir="$d"
  done

  local sj="${sj_dir:-$STAGES_DIR/08_takeover_a}/subjack.json"
  local dr="${dr_dir:-$STAGES_DIR/09_takeover_b}/dnsreaper.csv"

  # --- Parse engine A JSON ---
  if [ -f "$sj" ] && [ -s "$sj" ]; then
    python3 - "$sj" "$out" <<'PY'
import json, sys, csv
src, out = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(src))
except Exception:
    sys.exit(0)
if isinstance(data, dict):
    data = [data]
with open(out, 'a', newline='') as f:
    w = csv.writer(f, delimiter='\t')
    for r in data:
        sub = r.get('subdomain') or r.get('domain') or ''
        if not sub: continue
        vec = r.get('vector') or r.get('type') or 'CNAME'
        prov = r.get('provider') or r.get('service') or ''
        v = r.get('vulnerable')
        conf = 'CONFIRMED' if v in (True, 'true', 'VULNERABLE', 'vulnerable') else 'POTENTIAL'
        w.writerow([sub, vec, prov, conf, 'engine_a', src])
PY
  fi

  # --- Parse engine B CSV ---
  if [ -f "$dr" ] && [ -s "$dr" ]; then
    python3 - "$dr" "$out" <<'PY'
import csv, sys
src, out = sys.argv[1], sys.argv[2]
try:
    rows = list(csv.DictReader(open(src, errors='replace')))
except Exception:
    sys.exit(0)
with open(out, 'a', newline='') as f:
    w = csv.writer(f, delimiter='\t')
    for r in rows:
        sub = (r.get('domain') or r.get('subdomain') or '').strip()
        if not sub: continue
        sig  = (r.get('signature') or '').strip()
        conf = (r.get('confidence') or 'POTENTIAL').strip().upper()
        if conf not in ('CONFIRMED','POTENTIAL','UNLIKELY'):
            conf = 'POTENTIAL'
        w.writerow([sub, 'CNAME', sig, conf, 'engine_b', src])
PY
  fi

  # --- Add dangling CNAMEs as POTENTIAL takeover candidates ---
  if [ -s "$DATA/dangling_cnames.txt" ]; then
    while IFS= read -r line; do
      local sub cname
      sub="$(echo "$line" | awk -F' -> ' '{print $1}' | tr -d ' ')"
      cname="$(echo "$line" | awk -F' -> ' '{print $2}' | awk '{print $1}')"
      [ -z "$sub" ] && continue
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$sub" "CNAME" "$cname" "POTENTIAL" "dangling_cname" "$DATA/dangling_cnames.txt" >> "$out"
    done < "$DATA/dangling_cnames.txt"
  fi

  # --- Dedupe: prefer CONFIRMED > POTENTIAL > UNLIKELY, multi-engine > single ---
  python3 - "$out" <<'PY'
import sys, csv

path = sys.argv[1]
with open(path, errors='replace') as f:
    rows = list(csv.reader(f, delimiter='\t'))
header, body = rows[0], rows[1:]

rank = {'CONFIRMED': 0, 'POTENTIAL': 1, 'UNLIKELY': 2}
entries = {}  # sub -> {best_row, sources}
for r in body:
    if len(r) < 4: continue
    sub, conf, source = r[0], r[3], r[4] if len(r) > 4 else ''
    if sub not in entries:
        entries[sub] = {'row': r, 'sources': {source}}
    else:
        entries[sub]['sources'].add(source)
        if rank.get(conf, 9) < rank.get(entries[sub]['row'][3], 9):
            entries[sub]['row'] = r

# boost confidence if confirmed by multiple engines
for sub, info in entries.items():
    if len(info['sources']) > 1 and info['row'][3] == 'POTENTIAL':
        info['row'][3] = 'CONFIRMED'
        info['row'][4] = '+'.join(info['sources'])

with open(path, 'w', newline='') as f:
    w = csv.writer(f, delimiter='\t')
    w.writerow(header)
    for sub in sorted(entries.keys(), key=lambda s: rank.get(entries[s]['row'][3], 9)):
        w.writerow(entries[sub]['row'])
PY

  local n=$(($(wc -l < "$out") - 1))
  ok "merged takeover candidates: $n"

  if [ "$n" -gt 0 ]; then
    while IFS=$'\t' read -r sub vec prov conf src ev; do
      [ "$sub" = "subdomain" ] && continue
      case "$conf" in
        CONFIRMED) ok "CONFIRMED: $sub [$vec / $prov] ($src)" ;;
        POTENTIAL) warn "POTENTIAL: $sub [$vec / $prov] ($src)" ;;
        UNLIKELY)  info "unlikely:  $sub [$vec / $prov] ($src)" ;;
      esac
    done < "$out"
  fi
}
