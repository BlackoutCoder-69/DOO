#!/usr/bin/env bash
# Module 19: Cross-validation + scoring of all findings
run() {
  if ! have python3; then warn "python3 required for validation"; return 0; fi

  info "cross-validating findings..."

  RECON_TARGET="$TARGET" RECON_DATA="$DATA" RECON_STAGES="$STAGES_DIR" \
  python3 - <<'PY'
import os, json, csv
from pathlib import Path
from collections import defaultdict

target = os.environ["RECON_TARGET"]
data = Path(os.environ["RECON_DATA"])
stages = Path(os.environ["RECON_STAGES"])

findings = []
score = 0

def add(severity, category, detail, source=""):
    findings.append({
        "severity": severity,
        "category": category,
        "detail": detail,
        "source": source,
    })

# --- Takeover validation ---
tk_tsv = None
for d in stages.iterdir():
    if d.is_dir() and 'merge_takeover' in d.name:
        t = d / 'merged_candidates.tsv'
        if t.exists(): tk_tsv = t

if tk_tsv and tk_tsv.stat().st_size > 0:
    with open(tk_tsv, errors='replace') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            conf = row.get('confidence', '').upper()
            sub = row.get('subdomain', '')
            if conf == 'CONFIRMED':
                add('CRITICAL', 'takeover', f'Confirmed takeover: {sub}', 'merged_takeover')
                score += 10
            elif conf == 'POTENTIAL':
                add('HIGH', 'takeover', f'Potential takeover: {sub}', 'merged_takeover')
                score += 5

# --- Dangling CNAME cross-check ---
dangling = data / 'dangling_cnames.txt'
if dangling.exists():
    for line in dangling.read_text().splitlines():
        if line.strip():
            add('HIGH', 'dangling_cname', line.strip(), 'resolve')
            score += 4

# --- Zone transfer ---
axfr = data / 'axfr_results.txt'
if axfr.exists() and axfr.stat().st_size > 0:
    add('CRITICAL', 'zone_transfer', f'Zone transfer possible on {target}', 'dns')
    score += 15

# --- DNS findings ---
dns_findings = data / 'dns_findings.txt'
if dns_findings.exists():
    for line in dns_findings.read_text().splitlines():
        if 'WARN' in line:
            add('MEDIUM', 'dns_config', line.replace('WARN: ', ''), 'dns')
            score += 2

# --- Security headers ---
sec_headers = data / 'security_headers.txt'
if sec_headers.exists():
    missing = 0
    for line in sec_headers.read_text().splitlines():
        if line.startswith('MISS'):
            missing += 1
            add('LOW', 'missing_header', line.replace('MISS ', ''), 'webmisconfig')
    if missing >= 4:
        score += 3

# --- Sensitive paths ---
sens = data / 'sensitive_paths.txt'
if sens.exists():
    for line in sens.read_text().splitlines():
        if line.strip():
            sev = 'HIGH' if any(x in line for x in ['.env', '.git', 'backup', '.sql', 'phpinfo', 'actuator/env']) else 'MEDIUM'
            add(sev, 'exposed_path', line.strip(), 'webmisconfig')
            score += 6 if sev == 'HIGH' else 3

# --- JS secrets ---
js_secrets = data / 'js_secrets.txt'
if js_secrets.exists() and js_secrets.stat().st_size > 0:
    count = len(js_secrets.read_text().splitlines())
    add('HIGH', 'js_secrets', f'{count} potential secrets/keys in JavaScript files', 'js_extract')
    score += 7

# --- Nuclei findings ---
vuln_summary = data / 'vuln_summary.json'
if vuln_summary.exists():
    try:
        vs = json.loads(vuln_summary.read_text())
        by_sev = vs.get('by_severity', {})
        if by_sev.get('CRITICAL', 0):
            add('CRITICAL', 'nuclei', f'{by_sev["CRITICAL"]} critical nuclei findings', 'vuln_scan')
            score += by_sev['CRITICAL'] * 10
        if by_sev.get('HIGH', 0):
            add('HIGH', 'nuclei', f'{by_sev["HIGH"]} high nuclei findings', 'vuln_scan')
            score += by_sev['HIGH'] * 5
        if by_sev.get('MEDIUM', 0):
            add('MEDIUM', 'nuclei', f'{by_sev["MEDIUM"]} medium nuclei findings', 'vuln_scan')
            score += by_sev['MEDIUM'] * 2
    except: pass

# --- CORS ---
web_misc = data / 'web_misconfig_findings.txt'
if web_misc.exists():
    content = web_misc.read_text()
    if 'CORS' in content:
        add('MEDIUM', 'cors', 'Permissive CORS configuration', 'webmisconfig')
        score += 4

# --- WAF ---
waf = data / 'waf_results.txt'
waf_detected = False
if waf.exists():
    for line in waf.read_text().splitlines():
        if 'none detected' not in line.lower() and ':' in line:
            waf_detected = True

# --- Score calculation ---
risk_level = 'LOW'
if score >= 30: risk_level = 'CRITICAL'
elif score >= 15: risk_level = 'HIGH'
elif score >= 8: risk_level = 'MEDIUM'

# sort findings by severity
sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
findings.sort(key=lambda f: sev_order.get(f['severity'], 9))

# write validated findings
report = {
    'target': target,
    'risk_score': score,
    'risk_level': risk_level,
    'waf_detected': waf_detected,
    'total_findings': len(findings),
    'findings_by_severity': {},
    'findings': findings,
}

for f in findings:
    s = f['severity']
    report['findings_by_severity'][s] = report['findings_by_severity'].get(s, 0) + 1

(data / 'validated_findings.json').write_text(json.dumps(report, indent=2))

# text summary
lines = [
    f"Risk Score: {score} ({risk_level})",
    f"WAF/CDN: {'detected' if waf_detected else 'not detected'}",
    f"Total findings: {len(findings)}",
    "",
]
for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
    count = report['findings_by_severity'].get(sev, 0)
    if count:
        lines.append(f"  {sev}: {count}")
lines.append("")
for f in findings:
    lines.append(f"[{f['severity']}] {f['category']}: {f['detail']}")

(data / 'validated_findings.txt').write_text('\n'.join(lines))

PY

  if [ -s "$DATA/validated_findings.txt" ]; then
    ok "validation complete:"
    head -5 "$DATA/validated_findings.txt" | while IFS= read -r line; do
      info "  $line"
    done
  fi
}
