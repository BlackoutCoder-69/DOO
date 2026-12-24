#!/usr/bin/env bash
# Module 20: Enhanced report generation with risk scoring
run() {
  local rep="$OUT/report.md"

  # --- Markdown report ---
  {
    echo "# Recon Report — $TARGET"
    echo
    echo "- Generated: $(date)"
    echo "- Output dir: \`$OUT\`"
    echo "- Engine: doo v$VERSION"
    echo

    # risk score
    if [ -s "$DATA/validated_findings.txt" ]; then
      echo "## Risk Assessment"
      head -3 "$DATA/validated_findings.txt" | sed 's/^/> /'
      echo
    fi

    # stage status
    echo "## Stage Status"
    for i in "${!STAGE_NAMES[@]}"; do
      local n=$((i+1)) name="${STAGE_NAMES[$i]}"
      local label
      label="$(stage_display_label "$name")"
      if is_done "$name"; then echo "- [x] $n. $label"; else echo "- [ ] $n. $label"; fi
    done
    echo

    # takeover candidates
    local tk_tsv=""
    for d in "$STAGES_DIR"/10_*/; do
      [ -f "$d/merged_candidates.tsv" ] && tk_tsv="$d/merged_candidates.tsv"
    done
    echo "## Takeover Candidates"
    if [ -s "$tk_tsv" ]; then
      echo
      echo "| Subdomain | Vector | Provider | Confidence | Source | Proof |"
      echo "|---|---|---|---|---|---|"
      tail -n +2 "$tk_tsv" | while IFS=$'\t' read -r sub vec prov conf src ev; do
        local safe proof_dir=""
        safe=$(safe_name "$sub")
        for d in "$STAGES_DIR"/11_*/proofs/; do
          [ -f "${d}${safe}/PROOF.md" ] && proof_dir="${d}${safe}"
        done
        local plink=""
        [ -n "$proof_dir" ] && plink="[\`PROOF.md\`](${proof_dir}/PROOF.md)"
        echo "| \`$sub\` | $vec | $prov | **$conf** | $src | $plink |"
      done
    else
      echo "_none_"
    fi
    echo

    # validated findings
    if [ -s "$DATA/validated_findings.txt" ]; then
      echo "## Validated Findings"
      echo '```'
      cat "$DATA/validated_findings.txt"
      echo '```'
      echo
    fi

    # DNS summary
    echo "## DNS Summary"
    echo "### WHOIS highlights"
    [ -s "$DATA/whois_summary.txt" ] && sed 's/^/    /' "$DATA/whois_summary.txt" || echo "_none_"
    echo
    [ -s "$DATA/dns_findings.txt" ] && { echo "### DNS Findings"; sed 's/^/    /' "$DATA/dns_findings.txt"; echo; }

    # WAF/CDN
    echo "## WAF/CDN Detection"
    [ -s "$DATA/waf_results.txt" ] && sed 's/^/    /' "$DATA/waf_results.txt" || echo "_none_"
    echo

    # subdomains
    echo "## Subdomains ($(count_lines "$DATA/all_subs.txt" 2>/dev/null))"
    [ -s "$DATA/all_subs.txt" ] && head -100 "$DATA/all_subs.txt" | sed 's/^/    /' || echo "_none_"
    local total_subs
    total_subs="$(count_lines "$DATA/all_subs.txt" 2>/dev/null)"
    [ "$total_subs" -gt 100 ] && echo "    ... and $((total_subs - 100)) more"
    echo

    # security headers
    if [ -s "$DATA/security_headers.txt" ]; then
      echo "## Security Headers"
      sed 's/^/    /' "$DATA/security_headers.txt"
      echo
    fi

    # live hosts
    echo "## Live hosts ($(count_lines "$DATA/live_hosts.txt" 2>/dev/null))"
    [ -s "$DATA/live.txt" ] && head -50 "$DATA/live.txt" | sed 's/^/    /' || echo "_none_"
    echo

    # open ports
    echo "## Open ports / services"
    [ -s "$DATA/open_ports.txt" ] && sed 's/^/    /' "$DATA/open_ports.txt" || echo "_none_"
    echo

    # sensitive paths
    if [ -s "$DATA/sensitive_paths.txt" ]; then
      echo "## Exposed Sensitive Paths"
      sed 's/^/    /' "$DATA/sensitive_paths.txt"
      echo
    fi

    # JS findings
    if [ -s "$DATA/js_secrets.txt" ]; then
      echo "## JS Secrets/Keys Found"
      head -20 "$DATA/js_secrets.txt" | sed 's/^/    /'
      echo
    fi
    if [ -s "$DATA/js_api_paths.txt" ]; then
      echo "## JS API Endpoints ($(count_lines "$DATA/js_api_paths.txt"))"
      head -30 "$DATA/js_api_paths.txt" | sed 's/^/    /'
      echo
    fi

    # nuclei results
    if [ -s "$DATA/vuln_summary.txt" ]; then
      echo "## Vulnerability Scan Summary"
      sed 's/^/    /' "$DATA/vuln_summary.txt"
      echo
    fi

    # web misconfig
    local nikto_file=""
    for d in "$STAGES_DIR"/18_*/; do
      [ -f "$d/nikto.txt" ] && nikto_file="$d/nikto.txt"
    done
    echo "## Web Misconfig Highlights"
    if [ -s "$nikto_file" ]; then
      grep -E "^\+ " "$nikto_file" | head -40 | sed 's/^/    /'
    else
      echo "_none_"
    fi
    echo

    # URL stats
    echo "## URL Collection"
    echo "- Total URLs: $(count_lines "$DATA/urls.txt" 2>/dev/null)"
    echo "- With parameters: $(count_lines "$DATA/urls_params.txt" 2>/dev/null)"
    echo "- JavaScript files: $(count_lines "$DATA/urls_js.txt" 2>/dev/null)"
    echo "- API endpoints: $(count_lines "$DATA/urls_api.txt" 2>/dev/null)"
    echo "- Interesting files: $(count_lines "$DATA/urls_interesting.txt" 2>/dev/null)"
    echo
  } > "$rep"
  ok "report -> $rep"

  # --- HTML report ---
  if [ "${HTML_REPORT:-1}" -eq 1 ] && have python3; then
    _generate_html_report
  fi

  # --- JSON report ---
  if [ "${JSON_REPORT:-1}" -eq 1 ] && have python3; then
    _generate_json_report
  fi
}

_generate_html_report() {
  RECON_TARGET="$TARGET" RECON_OUT="$OUT" RECON_DATA="$DATA" \
  RECON_STAGES="$STAGES_DIR" RECON_VERSION="$VERSION" \
  RECON_STAGE_NAMES="${STAGE_NAMES[*]}" RECON_STATE="$STATE" \
  python3 - <<'PY' 2>>"$LOGFILE"
import os, re, html, datetime, csv, json
from pathlib import Path

target   = os.environ["RECON_TARGET"]
out      = Path(os.environ["RECON_OUT"])
data     = Path(os.environ["RECON_DATA"])
stages   = Path(os.environ["RECON_STAGES"])
state    = Path(os.environ.get("RECON_STATE", str(out / "state")))
version  = os.environ.get("RECON_VERSION", "")
names    = os.environ.get("RECON_STAGE_NAMES", "").split()

def rd(p, limit=None):
    try:
        lines = [l for l in Path(p).read_text(errors="replace").splitlines() if l.strip()]
    except: return []
    return lines[:limit] if limit else lines

def done(name):
    return (state / f"{name}.done").exists()

def stage_label(n):
    return {
        'takeover_a':'takeover-a','takeover_b':'takeover-b','merge_takeover':'merge-takeover',
        'takeover_proof':'takeover-proof','live':'live-probe','urls':'url-collect',
        'ports':'port-scan','vuln_scan':'vuln-scan','webmisconfig':'web-misconfig',
        'wildcard':'wildcard-filter','fingerprint':'fingerprint','waf':'waf-detect',
        'screenshot':'screenshot','js_extract':'js-extract','validate':'cross-validate',
    }.get(n, n)

subs      = rd(data / "all_subs.txt")
live      = rd(data / "live.txt")
urls      = rd(data / "urls.txt")
params    = rd(data / "urls_params.txt")
ports     = rd(data / "open_ports.txt")
whois     = rd(data / "whois_summary.txt")
waf       = rd(data / "waf_results.txt")
sec_hdr   = rd(data / "security_headers.txt")
sens_path = rd(data / "sensitive_paths.txt")
js_secrets = rd(data / "js_secrets.txt")
js_api    = rd(data / "js_api_paths.txt")

# validated findings
vf = {}
vf_path = data / "validated_findings.json"
if vf_path.exists():
    try: vf = json.loads(vf_path.read_text())
    except: pass

risk_score = vf.get('risk_score', 0)
risk_level = vf.get('risk_level', 'UNKNOWN')
risk_color = {'CRITICAL':'#ff5c5c','HIGH':'#ff8c42','MEDIUM':'#ffb703','LOW':'#19c37d'}.get(risk_level, '#8b98a9')

# takeover candidates
tk_rows_data = []
for d in stages.iterdir():
    if d.is_dir() and 'merge_takeover' in d.name:
        t = d / 'merged_candidates.tsv'
        if t.exists():
            try:
                with open(t, newline="", errors="replace") as f:
                    for row in csv.DictReader(f, delimiter="\t"):
                        tk_rows_data.append(row)
            except: pass

# nuclei summary
nuclei_lines = rd(data / "vuln_summary.txt")
nikto_lines = []
for d in stages.iterdir():
    if d.is_dir() and 'webmisconfig' in d.name:
        n = d / 'nikto.txt'
        if n.exists():
            nikto_lines = [l for l in rd(n) if l.startswith("+")][:80]

# stage status rows
stage_rows = ""
for i, n in enumerate(names, 1):
    ok = done(n)
    stage_rows += (
        f"<tr><td>{i}. {html.escape(stage_label(n))}</td>"
        f"<td class='{'ok' if ok else 'mut'}'>{'done' if ok else 'pending'}</td></tr>"
    )

# cards
cards = ""
for label, num, col in (
    ("Subdomains", len(subs), "#19c37d"),
    ("Live hosts", len(live), "#19c37d"),
    ("URLs", len(urls), "#4aa3ff"),
    ("Params", len(params), "#ffb703"),
    ("Open ports", len(ports), "#9d7bff"),
    ("Takeover", len(tk_rows_data), "#ff5c5c" if tk_rows_data else "#5b6675"),
    ("JS Secrets", len(js_secrets), "#ff5c5c" if js_secrets else "#5b6675"),
    ("Risk Score", risk_score, risk_color),
):
    cards += (
        f"<div class='card' style='border-color:{col}'>"
        f"<div class='n'>{num}</div><div class='l'>{html.escape(label)}</div></div>"
    )

# live host rows
live_rows = ""
for l in live[:200]:
    m = re.match(r"^(\S+)\s+\[(\d+)\]\s+\[(.*?)\](?:\s+\[(.*?)\])?", l)
    if m:
        url, code, title, tech = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        cc = ("#19c37d" if code.startswith("2") else
              "#ffb703" if code.startswith("3") else
              "#ff5c5c" if code.startswith(("4","5")) else "#8b98a9")
        live_rows += (
            f"<tr><td><span class='code' style='background:{cc}'>{code}</span></td>"
            f"<td class='mono'>{html.escape(url)}</td>"
            f"<td>{html.escape(title)}</td><td class='mut'>{html.escape(tech)}</td></tr>"
        )
    else:
        live_rows += f"<tr><td class='mono' colspan='4'>{html.escape(l)}</td></tr>"

def scroll(rows, maxh=340):
    if not rows: return "<p class='mut'>none</p>"
    body = "".join(f"<div class='line'>{html.escape(r)}</div>" for r in rows)
    return f"<div class='scroll' style='max-height:{maxh}px'>{body}</div>"

VERDICT_COLORS = {"CONFIRMED":"#ff5c5c","POTENTIAL":"#ffb703","UNLIKELY":"#8b98a9"}

tk_html_rows = ""
for r in tk_rows_data:
    v = (r.get("confidence") or "UNKNOWN").upper()
    vc = VERDICT_COLORS.get(v, "#8b98a9")
    sub = r.get("subdomain", "")
    tk_html_rows += (
        f"<tr>"
        f"<td class='mono'>{html.escape(sub)}</td>"
        f"<td>{html.escape(r.get('vector',''))}</td>"
        f"<td>{html.escape(r.get('provider',''))}</td>"
        f"<td><span class='code' style='background:{vc}'>{html.escape(v)}</span></td>"
        f"<td class='mut'>{html.escape(r.get('source',''))}</td>"
        f"</tr>"
    )

# findings table
findings_rows = ""
for f in vf.get('findings', [])[:50]:
    sev = f.get('severity', '')
    sc = {'CRITICAL':'#ff5c5c','HIGH':'#ff8c42','MEDIUM':'#ffb703','LOW':'#19c37d'}.get(sev, '#8b98a9')
    findings_rows += (
        f"<tr><td><span class='code' style='background:{sc}'>{html.escape(sev)}</span></td>"
        f"<td>{html.escape(f.get('category',''))}</td>"
        f"<td>{html.escape(f.get('detail',''))}</td>"
        f"<td class='mut'>{html.escape(f.get('source',''))}</td></tr>"
    )

port_rows  = "".join(f"<tr><td class='mono'>{html.escape(p)}</td></tr>" for p in ports)
nikto_rows = "".join(f"<li>{html.escape(n.lstrip('+ ').strip())}</li>" for n in nikto_lines)

css = """
:root{--bg:#0b0f14;--panel:#131a22;--line:#243040;--txt:#e6edf3;--mut:#8b98a9;--acc:#19c37d}
*{box-sizing:border-box}
body{font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif;margin:0;
     color:var(--txt);background:radial-gradient(1200px 500px at 20% -10%,#14283a 0,var(--bg) 60%)}
.wrap{max-width:1200px;margin:0 auto;padding:32px 24px 64px}
h1{margin:0;font-size:28px;letter-spacing:.5px}
.sub{color:var(--mut);margin:6px 0 22px;font-size:13px}
.badge{display:inline-block;font:700 11px/1 ui-monospace,monospace;color:#04110b;
       background:var(--acc);padding:6px 10px;border-radius:999px;margin-bottom:14px}
.risk-badge{display:inline-block;font:700 14px/1 ui-monospace,monospace;color:#fff;
       padding:8px 16px;border-radius:999px;margin:10px 0}
.cards{display:flex;gap:12px;margin:18px 0 8px;flex-wrap:wrap}
.card{flex:1;min-width:110px;border:1px solid var(--line);border-left-width:5px;
      border-radius:12px;padding:14px 16px;background:linear-gradient(180deg,#182230,#111821);text-align:center}
.card .n{font-size:30px;font-weight:800;line-height:1}
.card .l{color:var(--mut);font-size:11px;letter-spacing:1px;margin-top:6px}
h2{margin:34px 0 10px;font-size:16px;letter-spacing:.4px;color:#c9d5e2}
table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line);
      border-radius:12px;overflow:hidden;font-size:13px}
th,td{border-bottom:1px solid var(--line);padding:9px 11px;text-align:left;vertical-align:top}
tr:last-child td{border-bottom:0}
th{background:#0f161e;color:var(--mut);font-size:11px;letter-spacing:.6px;text-transform:uppercase}
tbody tr:hover{background:#18222e}
.code{color:#fff;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;word-break:break-all;color:#9fd3ff}
.mut{color:var(--mut)}
.ok{color:var(--acc);font-weight:700}
.scroll{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:auto;
        padding:8px 12px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.line{white-space:pre-wrap;word-break:break-all;padding:3px 0;border-bottom:1px solid #1a2430;color:#c2ccd8}
.line:last-child{border-bottom:0}
ul.findings{margin:0;padding-left:20px}
ul.findings li{margin:4px 0;color:#c2ccd8;font-size:13px}
code{font-family:ui-monospace,monospace;color:#9fd3ff;background:#0f161e;padding:2px 6px;border-radius:6px}
.section{margin:30px 0;padding:20px;background:var(--panel);border:1px solid var(--line);border-radius:12px}
nav.toc{margin:20px 0}
nav.toc a{color:#9fd3ff;text-decoration:none;margin-right:16px;font-size:13px}
nav.toc a:hover{color:#fff;text-decoration:underline}
"""

generated = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

doc = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon Report - {html.escape(target)}</title><style>{css}</style></head>
<body><div class="wrap">
<div class="badge">DOO RECON v{html.escape(version)}</div>
<h1>{html.escape(target)}</h1>
<div class="sub">{html.escape(generated)} &middot; out=<code>{html.escape(str(out))}</code></div>

<div class="risk-badge" style="background:{risk_color}">RISK: {html.escape(risk_level)} (score {risk_score})</div>

<div class="cards">{cards}</div>

<nav class="toc">
<a href="#findings">Findings</a>
<a href="#takeover">Takeover</a>
<a href="#live">Live Hosts</a>
<a href="#ports">Ports</a>
<a href="#headers">Headers</a>
<a href="#urls">URLs</a>
<a href="#subs">Subdomains</a>
<a href="#stages">Stages</a>
</nav>

<h2 id="findings">Validated Findings ({len(vf.get('findings',[]))})</h2>
<table><thead><tr><th>Severity</th><th>Category</th><th>Detail</th><th>Source</th></tr></thead>
<tbody>{findings_rows or "<tr><td class='mut' colspan='4'>none</td></tr>"}</tbody></table>

<h2 id="takeover">Takeover Candidates ({len(tk_rows_data)})</h2>
<table><thead><tr><th>Subdomain</th><th>Vector</th><th>Provider</th><th>Confidence</th><th>Source</th></tr></thead>
<tbody>{tk_html_rows or "<tr><td class='mut' colspan='5'>none</td></tr>"}</tbody></table>

<h2>WAF/CDN</h2>
{scroll(waf, 150)}

<h2>Security Headers</h2>
{scroll(sec_hdr, 200)}

<h2>Sensitive Paths ({len(sens_path)})</h2>
{scroll(sens_path, 200)}

<h2 id="live">Live Hosts ({len(live)})</h2>
<table><thead><tr><th>Code</th><th>URL</th><th>Title</th><th>Tech</th></tr></thead>
<tbody>{live_rows or "<tr><td class='mut' colspan='4'>none</td></tr>"}</tbody></table>

<h2 id="ports">Open Ports / Services ({len(ports)})</h2>
<table><thead><tr><th>Port / Service</th></tr></thead>
<tbody>{port_rows or "<tr><td class='mut'>none</td></tr>"}</tbody></table>

<h2>Nikto ({len(nikto_lines)})</h2>
<ul class="findings">{nikto_rows or "<li class='mut'>none</li>"}</ul>

<h2>JS Secrets ({len(js_secrets)})</h2>
{scroll(js_secrets[:30], 200)}

<h2>JS API Paths ({len(js_api)})</h2>
{scroll(js_api[:50], 200)}

<h2 id="urls">URLs with Parameters ({len(params)})</h2>
{scroll(params[:200], 380)}

<h2>WHOIS</h2>
{scroll(whois, 200)}

<h2 id="subs">Subdomains ({len(subs)})</h2>
{scroll(subs[:500], 340)}

<h2 id="stages">Stage Status</h2>
<table><thead><tr><th>Stage</th><th>Status</th></tr></thead>
<tbody>{stage_rows}</tbody></table>

<p class="sub">Full URL list ({len(urls)}): <code>{html.escape(str(data / 'urls.txt'))}</code></p>
</div></body></html>"""

(out / "report.html").write_text(doc)
PY
  [ -f "$OUT/report.html" ] && ok "html report -> $OUT/report.html" || warn "html render failed"
}

_generate_json_report() {
  RECON_TARGET="$TARGET" RECON_OUT="$OUT" RECON_DATA="$DATA" \
  RECON_STAGES="$STAGES_DIR" RECON_VERSION="$VERSION" \
  RECON_STAGE_NAMES="${STAGE_NAMES[*]}" RECON_LOGFILE="$LOGFILE" RECON_STATE="$STATE" \
  python3 - <<'PYJSON' 2>>"$LOGFILE"
import os, json, csv, datetime
from pathlib import Path

target  = os.environ["RECON_TARGET"]
out     = Path(os.environ["RECON_OUT"])
data    = Path(os.environ["RECON_DATA"])
stages  = Path(os.environ["RECON_STAGES"])
state   = Path(os.environ.get("RECON_STATE", str(out / "state")))
version = os.environ.get("RECON_VERSION", "")
names   = os.environ.get("RECON_STAGE_NAMES", "").split()
logfile = os.environ.get("RECON_LOGFILE", "")

def rd(p):
    try: return [l for l in Path(p).read_text(errors="replace").splitlines() if l.strip()]
    except: return []

def done(name):
    return (state / f"{name}.done").exists()

tk_rows = []
for d in stages.iterdir():
    if d.is_dir() and 'merge_takeover' in d.name:
        t = d / 'merged_candidates.tsv'
        if t.exists():
            try:
                with open(t, newline="", errors="replace") as f:
                    for row in csv.DictReader(f, delimiter="\t"):
                        tk_rows.append(row)
            except: pass

validated = {}
vf_path = data / "validated_findings.json"
if vf_path.exists():
    try: validated = json.loads(vf_path.read_text())
    except: pass

report = {
    "tool": "doo",
    "version": version,
    "target": target,
    "generated_at": datetime.datetime.now().astimezone().isoformat(),
    "output_dir": str(out),
    "risk_score": validated.get("risk_score", 0),
    "risk_level": validated.get("risk_level", "UNKNOWN"),
    "waf_detected": validated.get("waf_detected", False),
    "stages": [{"index": i+1, "name": n, "done": done(n)} for i, n in enumerate(names)],
    "summary": {
        "subdomains": len(rd(data / "all_subs.txt")),
        "subdomains_raw": len(rd(data / "all_subs_raw.txt")),
        "wildcard_domains": len(rd(data / "wildcard_domains.txt")),
        "live_hosts": len(rd(data / "live_hosts.txt")),
        "urls": len(rd(data / "urls.txt")),
        "url_params": len(rd(data / "urls_params.txt")),
        "js_files": len(rd(data / "urls_js.txt")),
        "api_endpoints": len(rd(data / "urls_api.txt")),
        "open_ports": len(rd(data / "open_ports.txt")),
        "takeover_candidates": len(tk_rows),
        "sensitive_paths": len(rd(data / "sensitive_paths.txt")),
        "js_secrets": len(rd(data / "js_secrets.txt")),
    },
    "findings": validated.get("findings", []),
    "takeover_candidates": tk_rows,
    "whois_summary": rd(data / "whois_summary.txt"),
    "dns_findings": rd(data / "dns_findings.txt"),
    "waf_results": rd(data / "waf_results.txt"),
    "security_headers": rd(data / "security_headers.txt"),
    "sensitive_paths": rd(data / "sensitive_paths.txt"),
    "subdomains": rd(data / "all_subs.txt"),
    "live_hosts": rd(data / "live.txt"),
    "open_ports": rd(data / "open_ports.txt"),
    "js_secrets": rd(data / "js_secrets.txt")[:30],
    "js_api_paths": rd(data / "js_api_paths.txt")[:50],
}

(out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
PYJSON
  [ -f "$OUT/report.json" ] && ok "json report -> $OUT/report.json" || warn "json render failed"
}
