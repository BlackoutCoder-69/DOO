#!/usr/bin/env bash
# Module 17: Full vulnerability scan — nuclei (all relevant templates, not just takeovers)
run() {
  if ! have nuclei; then warn "nuclei not installed, skipping"; return 0; fi

  local vuln_dir="$SDIR"
  local severity="${NUCLEI_SEVERITY:-info,low,medium,high,critical}"
  local targets=""

  # determine scan targets
  if [ -s "$DATA/live_hosts.txt" ]; then
    targets="$DATA/live_hosts.txt"
  elif [ -s "$DATA/all_subs.txt" ]; then
    targets="$DATA/all_subs.txt"
  else
    warn "no targets for nuclei scan"
    return 0
  fi

  local target_count
  target_count="$(count_lines "$targets")"
  info "vuln scan: nuclei on $target_count targets (severity: $severity)"

  # --- Full scan with all relevant template categories ---
  local -a nuclei_args=(
    -l "$targets"
    -severity "$severity"
    -silent
    -rate-limit "${THREADS:-50}"
    -timeout 15
    -retries 1
    -o "$vuln_dir/nuclei_all.txt"
    -json -je "$vuln_dir/nuclei_all.json"
  )

  # add specific templates if configured
  if [ -n "${NUCLEI_TEMPLATES:-}" ]; then
    nuclei_args+=(-t "$NUCLEI_TEMPLATES")
  fi

  # add exclusions
  if [ -n "${NUCLEI_EXCLUDE:-}" ]; then
    nuclei_args+=(-exclude-templates "$NUCLEI_EXCLUDE")
  fi

  nuclei "${nuclei_args[@]}" 2>>"$LOGFILE"

  # --- Run specific high-value template categories separately for clarity ---

  # takeover-specific
  nuclei -l "$targets" -t http/takeovers/ -severity "$severity" -silent \
    -o "$vuln_dir/nuclei_takeovers.txt" 2>>"$LOGFILE"

  # exposed panels
  nuclei -l "$targets" -t http/exposed-panels/ -severity "$severity" -silent \
    -o "$vuln_dir/nuclei_panels.txt" 2>>"$LOGFILE"

  # misconfigurations
  nuclei -l "$targets" -t http/misconfiguration/ -severity "$severity" -silent \
    -o "$vuln_dir/nuclei_misconfig.txt" 2>>"$LOGFILE"

  # CVEs
  nuclei -l "$targets" -t http/cves/ -severity medium,high,critical -silent \
    -o "$vuln_dir/nuclei_cves.txt" 2>>"$LOGFILE"

  # exposures (tokens, configs, etc.)
  nuclei -l "$targets" -t http/exposures/ -severity "$severity" -silent \
    -o "$vuln_dir/nuclei_exposures.txt" 2>>"$LOGFILE"

  # DNS-based checks
  if [ -s "$DATA/all_subs.txt" ]; then
    nuclei -l "$DATA/all_subs.txt" -t dns/ -severity "$severity" -silent \
      -o "$vuln_dir/nuclei_dns.txt" 2>>"$LOGFILE"
  fi

  # --- Parse and summarize results ---
  if [ -s "$vuln_dir/nuclei_all.json" ]; then
    python3 - "$vuln_dir/nuclei_all.json" "$vuln_dir" <<'PY'
import json, sys, collections
from pathlib import Path

src = sys.argv[1]
out_dir = Path(sys.argv[2])

findings = []
try:
    with open(src) as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try: findings.append(json.loads(line))
            except: pass
except: pass

severity_count = collections.Counter()
template_count = collections.Counter()
host_findings = collections.defaultdict(list)

for f in findings:
    info = f.get('info', {})
    sev = (info.get('severity') or 'unknown').upper()
    name = info.get('name', 'unknown')
    host = f.get('host', '')
    severity_count[sev] += 1
    template_count[name] += 1
    host_findings[host].append({'name': name, 'severity': sev, 'matched': f.get('matched-at', '')})

summary = {
    'total_findings': len(findings),
    'by_severity': dict(severity_count.most_common()),
    'top_templates': dict(template_count.most_common(20)),
    'hosts_affected': len(host_findings),
}

(out_dir / 'nuclei_summary.json').write_text(json.dumps(summary, indent=2))

lines = [f"Total findings: {len(findings)}"]
for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
    if severity_count[sev]:
        lines.append(f"  {sev}: {severity_count[sev]}")
lines.append(f"Hosts affected: {len(host_findings)}")
lines.append("")
lines.append("Top findings:")
for name, count in template_count.most_common(15):
    lines.append(f"  [{count}x] {name}")

(out_dir / 'nuclei_summary.txt').write_text('\n'.join(lines))
PY
    cp "$vuln_dir/nuclei_summary.txt" "$DATA/vuln_summary.txt" 2>/dev/null
    cp "$vuln_dir/nuclei_summary.json" "$DATA/vuln_summary.json" 2>/dev/null
  fi

  ok "vuln scan complete:"
  ok "  all: $(count_lines "$vuln_dir/nuclei_all.txt") findings"
  ok "  takeovers: $(count_lines "$vuln_dir/nuclei_takeovers.txt")"
  ok "  panels: $(count_lines "$vuln_dir/nuclei_panels.txt")"
  ok "  misconfig: $(count_lines "$vuln_dir/nuclei_misconfig.txt")"
  ok "  CVEs: $(count_lines "$vuln_dir/nuclei_cves.txt")"
  ok "  exposures: $(count_lines "$vuln_dir/nuclei_exposures.txt")"
}
