#!/usr/bin/env bash
#
# recon framework v4.1 - staged, resumable
#   Dual-engine takeover detection + proof bundle generation (read-only evidence)
#
set -uo pipefail

VERSION="4.1"

# ---------------------------------------------------------------------------
# Defaults / globals
# ---------------------------------------------------------------------------
TARGET=""
OUTBASE=""
FROM=0
TO=999
FORCE=0
SKIP=""
QUIET=0

OUT=""
STATE=""
DATA=""
STAGES_DIR=""
LOGFILE=""
SDIR=""

SUBJACK_BIN="${SUBJACK_BIN:-$HOME/go/bin/subjack}"
resolve_dnsreaper_dir() {
  local c
  for c in "${DNSREAPER_DIR:-}" "$SCRIPT_DIR" "$HOME/tools/dnsReaper" "$HOME/dnsReaper" "/opt/dnsReaper"; do
    if [ -n "$c" ] && [ -f "$c/main.py" ]; then
      printf '%s' "$c"
      return 0
    fi
  done
  if [ -n "${DNSREAPER_DIR:-}" ]; then
    printf '%s' "$DNSREAPER_DIR"
  else
    printf '%s' "$HOME/tools/dnsReaper"
  fi
}
DNSREAPER_DIR="$(resolve_dnsreaper_dir)"

STAGE_NAMES=(whois dns fingerprint subdomains resolve subjack dnsreaper merge_takeover takeover_proof live urls ports takeovers webmisconfig report)
STAGE_FUNCS=(s_whois s_dns s_fingerprint s_subdomains s_resolve s_subjack s_dnsreaper s_merge_takeover s_takeover_proof s_live s_urls s_ports s_takeovers s_webmisconfig s_report)

C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'
C_G=$'\033[32m'; C_Y=$'\033[33m'; C_R=$'\033[31m'; C_C=$'\033[36m'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
usage() {
  cat <<EOF
${C_B}doo recon${C_RESET} v${VERSION} - staged, resumable recon framework

Usage: $0 <domain-or-ip> [options]

Options:
  -o, --out DIR      Output directory (default: <target>). Reuse to resume.
      --from N       Start at stage N (inclusive)
      --to N         Stop after stage N (inclusive)
      --skip a,b     Comma-separated stage names to skip
      --force        Re-run stages even if marked done
      --list         List stages and exit
  -q, --quiet        Less console output
  -h, --help         Show this help

Stages:
  1  whois            2  dns              3  fingerprint
  4  subdomains       5  resolve          6  takeover-a
  7  takeover-b       8  merge_takeover   9  takeover_proof
  10 live             11 urls             12 ports
  13 takeovers        14 webmisconfig     15 report
EOF
}

log()  { printf '%s[%s]%s %s\n' "$C_DIM" "$(date +%H:%M:%S)" "$C_RESET" "$*" | tee -a "$LOGFILE"; }
info() { [ "$QUIET" -eq 1 ] && return; printf '%s[%s]%s %s\n' "$C_C" "$(date +%H:%M:%S)" "$C_RESET" "$*" | tee -a "$LOGFILE"; }
ok()   { printf '%s[%s] OK %s%s\n' "$C_G" "$(date +%H:%M:%S)" "$*" "$C_RESET" | tee -a "$LOGFILE"; }
warn() { printf '%s[%s] WARN %s%s\n' "$C_Y" "$(date +%H:%M:%S)" "$*" "$C_RESET" | tee -a "$LOGFILE"; }
err()  { printf '%s[%s] ERR %s%s\n' "$C_R" "$(date +%H:%M:%S)" "$*" "$C_RESET" | tee -a "$LOGFILE" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }
mark_done()  { : > "$STATE/$1.done"; }
is_done()    { [ -f "$STATE/$1.done" ]; }

# ---------------------------------------------------------------------------
# Arg parsing
# ---------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --list)    printf '%s\n' "${STAGE_NAMES[@]}"; exit 0 ;;
    -o|--out)  OUTBASE="${2:-}"; shift 2 ;;
    --from)    FROM="${2:-0}"; shift 2 ;;
    --to)      TO="${2:-999}"; shift 2 ;;
    --skip)    SKIP="${2:-}"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    -q|--quiet) QUIET=1; shift ;;
    -*)        err "unknown option: $1"; usage; exit 1 ;;
    *)         if [ -z "$TARGET" ]; then TARGET="$1"; else err "unexpected extra arg: $1"; exit 1; fi; shift ;;
  esac
done

if [ -z "$TARGET" ]; then usage; exit 1; fi

TARGET="${TARGET#http://}"; TARGET="${TARGET#https://}"; TARGET="${TARGET%%/*}"

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
SAFE_TARGET="$(echo "$TARGET" | tr '/\\:' '_')"
OUT="${OUTBASE:-$SAFE_TARGET}"
STATE="$OUT/state"
DATA="$OUT/data"
STAGES_DIR="$OUT/stages"
LOGDIR="$OUT/logs"
LOGFILE="$LOGDIR/recon.log"

mkdir -p "$STATE" "$DATA" "$STAGES_DIR" "$LOGDIR" || { echo "cannot create $OUT"; exit 1; }
[ -f "$LOGFILE" ] && [ "$FORCE" -eq 0 ] && info "Resuming in existing output dir: $OUT"
: >> "$LOGFILE"
[ "$FROM" -eq 0 ] && FROM=1

# ---------------------------------------------------------------------------
# Stage 1: WHOIS
# ---------------------------------------------------------------------------
s_whois() {
  local f="$SDIR/whois.txt"
  if ! have whois; then warn "whois not installed, skipping"; return 0; fi
  whois "$TARGET" >"$f" 2>>"$LOGFILE"
  grep -i -E "creat|registered|expir|registrar|updated" "$f" 2>/dev/null \
    | sed 's/^[[:space:]]*//' | sort -u > "$DATA/whois_summary.txt"
  ok "whois stage complete"
}

# ---------------------------------------------------------------------------
# Stage 2: DNS
# ---------------------------------------------------------------------------
s_dns() {
  if have dig; then
    dig "$TARGET" ANY +noall +answer > "$SDIR/dig_any.txt" 2>>"$LOGFILE"
    dig "$TARGET" +short         > "$SDIR/dig_short.txt" 2>>"$LOGFILE"
    cp "$SDIR/dig_short.txt" "$DATA/dns_short.txt"
    ok "dns lookup done"
  else warn "dns lookup module not installed"; fi
  if have dnsrecon; then
    dnsrecon -d "$TARGET" -c "$SDIR/dnsrecon.csv" >"$SDIR/dnsrecon.log" 2>>"$LOGFILE" \
      && ok "dns enum done" || warn "dns enum failed"
  else warn "dns enum module not installed"; fi
}

# ---------------------------------------------------------------------------
# Stage 3: Fingerprint
# ---------------------------------------------------------------------------
s_fingerprint() {
  if ! have whatweb; then warn "fingerprint module not installed, skipping"; return 0; fi
  whatweb "http://$TARGET" >"$SDIR/whatweb.txt" 2>>"$LOGFILE"
  whatweb "https://$TARGET" >>"$SDIR/whatweb.txt" 2>>"$LOGFILE"
  ok "fingerprint stage complete"
}

# ---------------------------------------------------------------------------
# Stage 4: Subdomains
# ---------------------------------------------------------------------------
s_subdomains() {
  : > "$SDIR/subfinder.txt"; : > "$SDIR/amass_subs.txt"; : > "$SDIR/crtsh.txt"
  if have subfinder; then
    subfinder -d "$TARGET" -all -silent -o "$SDIR/subfinder.txt" 2>>"$LOGFILE" \
      && ok "passive source A: $(wc -l <"$SDIR/subfinder.txt") subs" || warn "passive source A failed"
  else warn "subdomain source A not installed"; fi
  if have amass; then
    amass enum -d "$TARGET" >"$SDIR/amass_raw.txt" 2>>"$LOGFILE"
    grep -oE "[a-zA-Z0-9._-]+\.${TARGET//./\\.}" "$SDIR/amass_raw.txt" 2>/dev/null \
      | sort -u > "$SDIR/amass_subs.txt"
    ok "passive source B: $(wc -l <"$SDIR/amass_subs.txt") subs"
  else warn "subdomain source B not installed"; fi
  if have curl && have jq; then
    curl -s --max-time 60 "https://crt.sh/?q=%25.${TARGET}&output=json" \
      | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' | sort -u > "$SDIR/crtsh.txt"
    ok "cert transparency: $(wc -l <"$SDIR/crtsh.txt") names"
  else warn "cert transparency module missing"; fi
  cat "$SDIR/subfinder.txt" "$SDIR/amass_subs.txt" "$SDIR/crtsh.txt" 2>/dev/null \
    | sed 's/\*\.//g' | tr 'A-Z' 'a-z' | grep -E "\.${TARGET//./\\.}$" | sort -u > "$DATA/all_subs.txt"
  echo "$TARGET" >> "$DATA/all_subs.txt"
  sort -u "$DATA/all_subs.txt" -o "$DATA/all_subs.txt"
  ok "merged subdomains: $(wc -l <"$DATA/all_subs.txt") -> data/all_subs.txt"
}

# ---------------------------------------------------------------------------
# Stage 5: Resolve
# ---------------------------------------------------------------------------
s_resolve() {
  if ! have dnsx; then warn "resolve module not installed, skipping"; return 0; fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains to resolve"; return 0; fi
  dnsx -l "$DATA/all_subs.txt" -a -resp -o "$SDIR/resolved.txt" 2>>"$LOGFILE" \
    && ok "A records: $(wc -l <"$SDIR/resolved.txt")" || warn "resolve (A) failed"
  dnsx -l "$DATA/all_subs.txt" -cname -resp -o "$SDIR/cnames.txt" 2>>"$LOGFILE" \
    && ok "CNAMEs: $(wc -l <"$SDIR/cnames.txt")" || warn "resolve (CNAME) failed"
  cp "$SDIR/cnames.txt" "$DATA/cnames.txt" 2>/dev/null
  cp "$SDIR/resolved.txt" "$DATA/resolved.txt" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Stage 6: subjack
# ---------------------------------------------------------------------------
s_subjack() {
  local sj="$SUBJACK_BIN"
  if [ ! -x "$sj" ]; then
    if have subjack; then sj="subjack"; else
      warn "takeover module A not found"
      return 0
    fi
  fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi

  info "takeover check A: multi-vector scan"
  "$sj" -w "$DATA/all_subs.txt" \
        -a -ns -ar -axfr -mail -srv -ssl \
        -t 50 -timeout 30 \
        -o "$SDIR/subjack.json" \
        2>>"$LOGFILE"

  if [ -f "$SDIR/subjack.json" ] && [ -s "$SDIR/subjack.json" ]; then
    local hits
    hits=$(python3 -c "import json; print(len(json.load(open('$SDIR/subjack.json'))))" 2>/dev/null || echo 0)
    ok "takeover check A: $hits findings"
  else
    warn "takeover check A produced no output; writing empty result"
    echo '[]' > "$SDIR/subjack.json"
  fi
}

# ---------------------------------------------------------------------------
# Stage 7: dnsReaper
# ---------------------------------------------------------------------------
s_dnsreaper() {
  local d="$DNSREAPER_DIR"
  if [ ! -f "$d/main.py" ]; then
    warn "takeover module B not found"
    return 0
  fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi

  # Resolve python: prefer venv, else system python3
  local py
  if [ -x "$d/venv/bin/python" ]; then
    py="$d/venv/bin/python"
  elif have python3; then
    py="$(command -v python3)"
    warn "takeover module B venv not found; using system python3 (may lack deps)"
  else
    warn "python3 not found; skipping dnsReaper"
    return 0
  fi

  info "takeover check B: scanning $(wc -l <"$DATA/all_subs.txt") subdomains"

  # Run dnsReaper inside its directory so imports resolve
  local out_csv="$SDIR/dnsreaper.csv"
  local out_log="$SDIR/dnsreaper.log"

  (
    cd "$d" && \
    "$py" main.py file \
      --filename "$DATA/all_subs.txt" \
      --out "$out_csv" \
      --out-format csv \
      --parallelism 30
  ) >"$out_log" 2>&1

  local rc=$?

  if [ -f "$out_csv" ]; then
    local hits
    hits=$(( $(wc -l < "$out_csv") - 1 ))
    [ "$hits" -lt 0 ] && hits=0
    ok "takeover check B: $hits findings"
  else
    warn "takeover check B produced no output (rc=$rc)"
    printf 'domain,signature,info,confidence\n' > "$out_csv"
  fi
}

# ---------------------------------------------------------------------------
# Stage 8: Merge + dedupe
# ---------------------------------------------------------------------------
s_merge_takeover() {
  local out="$SDIR/merged_candidates.tsv"
  : > "$out"
  printf 'subdomain\tvector\tprovider\tconfidence\tsource\tevidence\n' > "$out"

  local sj="$STAGES_DIR/06_subjack/subjack.json"
  local dr="$STAGES_DIR/07_dnsreaper/dnsreaper.csv"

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

  # --- Dedupe: prefer CONFIRMED > POTENTIAL > UNLIKELY ---
  python3 - "$out" <<'PY'
import sys, csv
path = sys.argv[1]
with open(path, errors='replace') as f:
    rows = list(csv.reader(f, delimiter='\t'))
header, body = rows[0], rows[1:]
rank = {'CONFIRMED': 0, 'POTENTIAL': 1, 'UNLIKELY': 2}
best = {}
for r in body:
    if len(r) < 4: continue
    sub, conf = r[0], r[3]
    if sub not in best or rank.get(conf, 9) < rank.get(best[sub][3], 9):
        best[sub] = r
with open(path, 'w', newline='') as f:
    w = csv.writer(f, delimiter='\t')
    w.writerow(header)
    for r in sorted(best.values(), key=lambda x: rank.get(x[3], 9)):
        w.writerow(r)
PY

  local n=$(($(wc -l < "$out") - 1))
  ok "merged takeover candidates: $n -> $out"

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

# ---------------------------------------------------------------------------
# Stage 9: Proof bundles
# ---------------------------------------------------------------------------
s_takeover_proof() {
  local in_tsv="$STAGES_DIR/08_merge_takeover/merged_candidates.tsv"
  local proof_dir="$SDIR/proofs"
  mkdir -p "$proof_dir"
  [ ! -s "$in_tsv" ] && { warn "no candidates to prove"; return 0; }

  local bundles=0
  while IFS=$'\t' read -r sub vector provider confidence source evidence; do
    [ "$sub" = "subdomain" ] && continue
    [ -z "$sub" ] && continue
    case "$confidence" in
      CONFIRMED|POTENTIAL) ;;
      *) continue ;;
    esac

    local safe_sub=$(echo "$sub" | tr '/:' '__')
    local pdir="$proof_dir/$safe_sub"
    mkdir -p "$pdir"

    {
      echo "# DNS trace for $sub ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
      echo "## CNAME"; dig +short CNAME "$sub" 2>/dev/null
      echo "## A";     dig +short A "$sub" 2>/dev/null
      echo "## NS";    dig +short NS "$sub" 2>/dev/null
      echo "## TXT";   dig +short TXT "$sub" 2>/dev/null
      echo "## MX";    dig +short MX "$sub" 2>/dev/null
      echo "## SRV";   dig +short SRV "_sip._tcp.$sub" 2>/dev/null
    } > "$pdir/dns_trace.txt"

    curl -sL --max-time 20 -D "$pdir/response_headers.txt" \
         -o "$pdir/response_body.html" "https://$sub" 2>/dev/null || \
    curl -sL --max-time 20 -D "$pdir/response_headers.txt" \
         -o "$pdir/response_body.html" "http://$sub" 2>/dev/null || \
    echo "(no HTTP response)" > "$pdir/response_body.html"
    head -c 20480 "$pdir/response_body.html" > "$pdir/body.tmp" && \
      mv "$pdir/body.tmp" "$pdir/response_body.html"

    if have openssl; then
      timeout 10 bash -c "echo | openssl s_client -connect ${sub}:443 -servername ${sub} 2>/dev/null \
        | openssl x509 -noout -subject -issuer -dates -ext subjectAltName" \
        > "$pdir/tls_cert.txt" 2>/dev/null || echo "(no TLS)" > "$pdir/tls_cert.txt"
    else
      echo "(openssl not installed)" > "$pdir/tls_cert.txt"
    fi

    local sha=""
    have sha256sum && sha=$(sha256sum "$pdir/response_body.html" | awk '{print $1}')

    {
      echo "# Takeover Proof — $sub"
      echo
      echo "> **Confidence:** \`$confidence\`  "
      echo "> **Vector:** \`$vector\`  "
      echo "> **Provider:** \`$provider\`  "
      echo "> **Source engine:** \`$source\`  "
      echo "> **Generated:** $(date -u +%Y-%m-%dT%H:%M:%SZ)  "
      echo "> **Engine:** doo v$VERSION"
      echo
      echo "## Summary"
      echo "| Field | Value |"
      echo "|---|---|"
      echo "| Subdomain | \`$sub\` |"
      echo "| Vector | $vector |"
      echo "| Provider | $provider |"
      echo "| Confidence | **$confidence** |"
      echo "| Source | $source |"
      echo "| Body SHA-256 | \`$sha\` |"
      echo
      echo "## Evidence files"
      echo "- \`dns_trace.txt\` — CNAME/A/NS/TXT/MX/SRV"
      echo "- \`response_headers.txt\` — HTTP response headers"
      echo "- \`response_body.html\` — first 20 KB (SHA-256 above)"
      echo "- \`tls_cert.txt\` — TLS certificate details"
      echo
      echo "## Claim instructions (AUTHORIZED TESTING ONLY)"
      echo "> ⚠️ Only proceed with written authorization from the domain owner."
      echo
      case "$vector" in
        CNAME)
          case "$provider" in
            *s3*|*S3*)        echo "S3: \`aws s3 mb s3://<bucket>\` + \`aws s3 website s3://<bucket> --index-document index.html\`" ;;
            *github*)         echo "GitHub Pages: create repo, enable Pages, add CNAME (TXT verification may be required)" ;;
            *heroku*)         echo "Heroku: \`heroku create <app>\` + \`heroku domains:add $sub\`" ;;
            *netlify*)        echo "Netlify: create site, add domain (TXT verification required)" ;;
            *vercel*)         echo "Vercel: \`vercel domains add $sub\` (TXT verification required)" ;;
            *azurewebsites*)  echo "Azure App Service: create app with matching name (TXT asuid verification may be required)" ;;
            *surge*)          echo "Surge: \`surge ./marker <name>.surge.sh\` + \`surge alias ... $sub\`" ;;
            *cloudfront*)     echo "CloudFront: create distribution with matching CNAME" ;;
            *)                echo "Manual: consult provider docs for claiming the resource name" ;;
          esac
          ;;
        NS)   echo "NS delegation takeover: register the expired/deleted NS domain or create matching cloud DNS zone." ;;
        A|AR) echo "Stale A record: check if the IP is reclaimable on the cloud provider." ;;
        AXFR) echo "AXFR: **Do not proceed** — report zone transfer exposure to owner." ;;
        MAIL|SPF|MX) echo "Email takeover: register the expired domain in SPF include or MX target." ;;
        SRV)  echo "SRV takeover: register the expired domain named in the SRV target." ;;
        *)    echo "Manual verification required." ;;
      esac
      echo
      echo "## Cleanup"
      echo "Remove the claimed resource immediately after capturing evidence."
    } > "$pdir/PROOF.md"

    bundles=$((bundles + 1))
    ok "proof: $pdir/ ($confidence, $vector, $provider)"
  done < "$in_tsv"

  local index="$proof_dir/INDEX.md"
  {
    echo "# Takeover Proof Index"
    echo
    echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "| Subdomain | Vector | Provider | Confidence | Source | Proof |"
    echo "|---|---|---|---|---|---|"
    while IFS=$'\t' read -r sub vector provider confidence source evidence; do
      [ "$sub" = "subdomain" ] && continue
      [ -z "$sub" ] && continue
      case "$confidence" in
        CONFIRMED|POTENTIAL)
          safe_sub=$(echo "$sub" | tr '/:' '__')
          echo "| \`$sub\` | $vector | $provider | **$confidence** | $source | [\`PROOF.md\`]($safe_sub/PROOF.md) |"
          ;;
      esac
    done < "$in_tsv"
  } > "$index"

  ok "takeover proofs: $bundles bundles -> $proof_dir/"
}

# ---------------------------------------------------------------------------
# Stage 10: Live
# ---------------------------------------------------------------------------
s_live() {
  local hx="httpx"
  have httpx-toolkit && hx="httpx-toolkit"
  if ! have "$hx"; then warn "live probe module not installed, skipping"; return 0; fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi
  "$hx" -l "$DATA/all_subs.txt" -status-code -title -tech-detect -silent \
    -o "$SDIR/live.txt" 2>>"$LOGFILE"
  awk '{print $1}' "$SDIR/live.txt" 2>/dev/null | grep -E '^https?://' | sort -u > "$DATA/live_hosts.txt"
  cp "$SDIR/live.txt" "$DATA/live.txt" 2>/dev/null
  ok "live hosts: $(wc -l <"$DATA/live_hosts.txt")"
}

# ---------------------------------------------------------------------------
# Stage 11: URLs
# ---------------------------------------------------------------------------
s_urls() {
  : > "$SDIR/gau.txt"; : > "$SDIR/wayback.txt"
  if have gau; then
    timeout 900 bash -c "echo '$TARGET' | gau --threads 10 --subs" >"$SDIR/gau.txt" 2>>"$LOGFILE" \
      && ok "url source A: $(wc -l <"$SDIR/gau.txt") urls" || warn "url source A failed"
  else warn "url source A not installed"; fi
  if have waybackurls; then
    timeout 300 bash -c "echo '$TARGET' | waybackurls" >"$SDIR/wayback.txt" 2>>"$LOGFILE" \
      && ok "url source B: $(wc -l <"$SDIR/wayback.txt") urls" || warn "url source B failed"
  fi
  cat "$SDIR/gau.txt" "$SDIR/wayback.txt" 2>/dev/null | sort -u > "$DATA/urls.txt"
  grep '=' "$DATA/urls.txt" 2>/dev/null | sort -u > "$DATA/urls_params.txt"
  ok "urls: $(wc -l <"$DATA/urls.txt") (params: $(wc -l <"$DATA/urls_params.txt"))"
}

# ---------------------------------------------------------------------------
# Stage 12: Ports
# ---------------------------------------------------------------------------
s_ports() {
  if ! have nmap; then warn "port scan module not installed, skipping"; return 0; fi
  nmap -sV -Pn --top-ports 1000 "$TARGET" -oN "$SDIR/nmap.txt" >/dev/null 2>>"$LOGFILE" \
    && ok "port scan done" || warn "port scan failed"
  grep -E "^[0-9]+/tcp" "$SDIR/nmap.txt" 2>/dev/null > "$DATA/open_ports.txt"
}

# ---------------------------------------------------------------------------
# Stage 13: Nuclei
# ---------------------------------------------------------------------------
s_takeovers() {
  if ! have nuclei; then warn "template scan module not installed, skipping"; return 0; fi
  if [ ! -s "$DATA/all_subs.txt" ]; then warn "no subdomains"; return 0; fi
  nuclei -l "$DATA/all_subs.txt" -t http/takeovers/ \
    -severity info,low,medium,high,critical -silent \
    -o "$SDIR/takeovers.txt" 2>>"$LOGFILE" \
    && ok "template scan: $(wc -l <"$SDIR/takeovers.txt" 2>/dev/null || echo 0) hits" \
    || warn "template scan failed"
}

# ---------------------------------------------------------------------------
# Stage 14: Nikto
# ---------------------------------------------------------------------------
s_webmisconfig() {
  if ! have nikto; then warn "web misconfig module not installed, skipping"; return 0; fi
  nikto -h "https://$TARGET" -output "$SDIR/nikto.txt" >/dev/null 2>>"$LOGFILE" \
    && ok "web misconfig scan done" || warn "web misconfig scan failed"
}

# ---------------------------------------------------------------------------
# Stage 15: Report
# ---------------------------------------------------------------------------
s_report() {
  local rep="$OUT/report.md"
  local tk_tsv="$STAGES_DIR/08_merge_takeover/merged_candidates.tsv"
  local proof_dir="$STAGES_DIR/09_takeover_proof/proofs"

  {
    echo "# Recon Report — $TARGET"
    echo
    echo "- Generated: $(date)"
    echo "- Output dir: \`$OUT\`"
    echo "- Engine: doo v$VERSION"
    echo
    echo "## Stage Status"
    for i in "${!STAGE_NAMES[@]}"; do
      n=$((i+1)); name="${STAGE_NAMES[$i]}"
      label="$name"
      case "$name" in
        subjack) label="takeover-a" ;;
        dnsreaper) label="takeover-b" ;;
        merge_takeover) label="merge-takeover" ;;
        takeover_proof) label="takeover-proof" ;;
        live) label="live-probe" ;;
        urls) label="url-collect" ;;
        ports) label="port-scan" ;;
        takeovers) label="template-scan" ;;
        webmisconfig) label="web-misconfig" ;;
      esac
      if is_done "$name"; then echo "- [x] $n. $label"; else echo "- [ ] $n. $label"; fi
    done
    echo

    echo "## Takeover Candidates"
    if [ -s "$tk_tsv" ]; then
      echo
      echo "| Subdomain | Vector | Provider | Confidence | Source | Proof |"
      echo "|---|---|---|---|---|---|"
      tail -n +2 "$tk_tsv" | while IFS=$'\t' read -r sub vec prov conf src ev; do
        safe=$(echo "$sub" | tr '/:' '__')
        plink=""
        [ -f "$proof_dir/$safe/PROOF.md" ] && plink="[\`PROOF.md\`](stages/09_takeover_proof/proofs/$safe/PROOF.md)"
        echo "| \`$sub\` | $vec | $prov | **$conf** | $src | $plink |"
      done
      echo
      echo "### Confidence legend"
      echo "- **CONFIRMED** — provider fingerprint matched; strong takeover candidate"
      echo "- **POTENTIAL** — dangling or fingerprint partial; manual review needed"
      echo "- **UNLIKELY** — low confidence; informational"
    else
      echo "_none_"
    fi
    echo

    echo "## WHOIS highlights"
    [ -s "$DATA/whois_summary.txt" ] && sed 's/^/    /' "$DATA/whois_summary.txt" || echo "_none_"
    echo

    echo "## Subdomains ($(wc -l <"$DATA/all_subs.txt" 2>/dev/null || echo 0))"
    [ -s "$DATA/all_subs.txt" ] && sed 's/^/    /' "$DATA/all_subs.txt" || echo "_none_"
    echo

    echo "## Live hosts ($(wc -l <"$DATA/live_hosts.txt" 2>/dev/null || echo 0))"
    [ -s "$DATA/live.txt" ] && sed 's/^/    /' "$DATA/live.txt" || echo "_none_"
    echo

    echo "## Open ports / services"
    [ -s "$DATA/open_ports.txt" ] && sed 's/^/    /' "$DATA/open_ports.txt" || echo "_none_"
    echo

    echo "## Takeover Scan"
    [ -s "$STAGES_DIR/13_takeovers/takeovers.txt" ] && sed 's/^/    /' "$STAGES_DIR/13_takeovers/takeovers.txt" || echo "_none_"
    echo

    echo "## Web Misconfig Highlights"
    [ -s "$STAGES_DIR/14_webmisconfig/nikto.txt" ] && grep -E "^\+ " "$STAGES_DIR/14_webmisconfig/nikto.txt" | head -40 | sed 's/^/    /' || echo "_none_"
    echo
  } > "$rep"
  ok "report -> $rep"

  # ---- HTML dashboard ----
  if ! have python3; then warn "python3 missing"; return 0; fi

  RECON_TARGET="$TARGET" RECON_OUT="$OUT" RECON_DATA="$DATA" \
  RECON_STAGES="$STAGES_DIR" RECON_VERSION="$VERSION" \
  RECON_STAGE_NAMES="${STAGE_NAMES[*]}" \
  python3 - <<'PY' 2>>"$LOGFILE"
import os, re, html, datetime, csv
from pathlib import Path

target   = os.environ["RECON_TARGET"]
out      = Path(os.environ["RECON_OUT"])
data     = Path(os.environ["RECON_DATA"])
stages   = Path(os.environ["RECON_STAGES"])
version  = os.environ.get("RECON_VERSION", "")
names    = os.environ.get("RECON_STAGE_NAMES", "").split()

def rd(p, limit=None):
    try:
        lines = [l for l in Path(p).read_text(errors="replace").splitlines() if l.strip()]
    except Exception:
        return []
    return lines[:limit] if limit else lines

subs      = rd(data / "all_subs.txt")
live      = rd(data / "live.txt")
urls      = rd(data / "urls.txt")
params    = rd(data / "urls_params.txt")
ports     = rd(data / "open_ports.txt")
nikto     = [l for l in rd(stages / "14_webmisconfig" / "nikto.txt") if l.startswith("+")][:80]
whois     = rd(data / "whois_summary.txt")
nuclei_tk = rd(stages / "13_takeovers" / "takeovers.txt")

tk_rows_data = []
tk_tsv = stages / "08_merge_takeover" / "merged_candidates.tsv"
if tk_tsv.exists():
    try:
        with open(tk_tsv, newline="", errors="replace") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                tk_rows_data.append(row)
    except Exception:
        pass

def done(name):
    return (out / "state" / f"{name}.done").exists()

def stage_label(n):
    return {
        'subjack':'takeover-a','dnsreaper':'takeover-b','merge_takeover':'merge-takeover',
        'takeover_proof':'takeover-proof','live':'live-probe','urls':'url-collect',
        'ports':'port-scan','takeovers':'template-scan','webmisconfig':'web-misconfig'
    }.get(n, n)

stage_rows = ""
for i, n in enumerate(names, 1):
    ok = done(n)
    stage_rows += (
        f"<tr><td>{i}. {html.escape(stage_label(n))}</td>"
        f"<td class='{'ok' if ok else 'mut'}'>{'done' if ok else 'pending'}</td></tr>"
    )

cards = ""
for label, num, col in (
    ("Subdomains", len(subs), "#19c37d"),
    ("Live hosts", len(live), "#19c37d"),
    ("URLs", len(urls), "#4aa3ff"),
    ("Params", len(params), "#ffb703"),
    ("Open ports", len(ports), "#9d7bff"),
    ("Takeover cands", len(tk_rows_data), "#ff5c5c" if tk_rows_data else "#5b6675"),
):
    cards += (
        f"<div class='card' style='border-color:{col}'>"
        f"<div class='n'>{num}</div><div class='l'>{html.escape(label)}</div></div>"
    )

live_rows = ""
for l in live:
    m = re.match(r"^(\S+)\s+\[(\d+)\]\s+\[(.*?)\](?:\s+\[(.*?)\])?", l)
    if m:
        url, code, title, tech = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        cc = ("#19c37d" if code.startswith("2") else
              "#ffb703" if code.startswith("3") else
              "#ff5c5c" if code.startswith(("4", "5")) else "#8b98a9")
        live_rows += (
            f"<tr><td><span class='code' style='background:{cc}'>{code}</span></td>"
            f"<td class='mono'>{html.escape(url)}</td>"
            f"<td>{html.escape(title)}</td><td class='mut'>{html.escape(tech)}</td></tr>"
        )
    else:
        live_rows += f"<tr><td class='mono' colspan='4'>{html.escape(l)}</td></tr>"

def scroll(rows, maxh=340):
    if not rows:
        return "<p class='mut'>none</p>"
    body = "".join(f"<div class='line'>{html.escape(r)}</div>" for r in rows)
    return f"<div class='scroll' style='max-height:{maxh}px'>{body}</div>"

VERDICT_COLORS = {"CONFIRMED":"#ff5c5c","POTENTIAL":"#ffb703","UNLIKELY":"#8b98a9"}

proof_dir = stages / "09_takeover_proof" / "proofs"
tk_html_rows = ""
for r in tk_rows_data:
    v = (r.get("confidence") or "UNKNOWN").upper()
    vc = VERDICT_COLORS.get(v, "#8b98a9")
    sub = r.get("subdomain", "")
    safe = re.sub(r'[/:]', '_', sub)
    pp = proof_dir / safe / "PROOF.md"
    proof_cell = (f"<a class='link' href='{html.escape(str(pp.relative_to(out)))}'>PROOF.md</a>"
                  if pp.exists() else "<span class='mut'>—</span>")
    tk_html_rows += (
        f"<tr>"
        f"<td class='mono'>{html.escape(sub)}</td>"
        f"<td>{html.escape(r.get('vector',''))}</td>"
        f"<td>{html.escape(r.get('provider',''))}</td>"
        f"<td><span class='code' style='background:{vc}'>{html.escape(v)}</span></td>"
        f"<td class='mut'>{html.escape(r.get('source',''))}</td>"
        f"<td>{proof_cell}</td>"
        f"</tr>"
    )

port_rows  = "".join(f"<tr><td class='mono'>{html.escape(p)}</td></tr>" for p in ports)
nikto_rows = "".join(f"<li>{html.escape(n.lstrip('+ ').strip())}</li>" for n in nikto)
nuclei_rows = "".join(f"<tr><td class='mono'>{html.escape(t)}</td></tr>" for t in nuclei_tk)

css = """
:root{--bg:#0b0f14;--panel:#131a22;--line:#243040;--txt:#e6edf3;--mut:#8b98a9;--acc:#19c37d}
*{box-sizing:border-box}
body{font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif;margin:0;
     color:var(--txt);background:radial-gradient(1200px 500px at 20% -10%,#14283a 0,var(--bg) 60%)}
.wrap{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
h1{margin:0;font-size:26px;letter-spacing:.5px}
.sub{color:var(--mut);margin:6px 0 22px;font-size:13px}
.badge{display:inline-block;font:700 11px/1 ui-monospace,monospace;color:#04110b;
       background:var(--acc);padding:6px 10px;border-radius:999px;margin-bottom:14px}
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
.link{color:#9fd3ff;text-decoration:none;border-bottom:1px dashed #4aa3ff}
.link:hover{color:#fff}
.scroll{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:auto;
        padding:8px 12px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.line{white-space:pre-wrap;word-break:break-all;padding:3px 0;border-bottom:1px solid #1a2430;color:#c2ccd8}
.line:last-child{border-bottom:0}
ul.findings{margin:0;padding-left:20px}
ul.findings li{margin:4px 0;color:#c2ccd8;font-size:13px}
code{font-family:ui-monospace,monospace;color:#9fd3ff;background:#0f161e;padding:2px 6px;border-radius:6px}
.legend{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 0;font-size:12px}
.legend span{padding:3px 8px;border-radius:6px;color:#fff;font-weight:700}
"""

generated = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

doc = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon Report - {html.escape(target)}</title><style>{css}</style></head>
<body><div class="wrap">
<div class="badge">RECON REPORT v{html.escape(version)}</div>
<h1>{html.escape(target)}</h1>
<div class="sub">recon.sh v{html.escape(version)} &middot; {html.escape(generated)}
&middot; out=<code>{html.escape(str(out))}</code></div>
<div class="cards">{cards}</div>

<h2>Stage status</h2>
<table><thead><tr><th>Stage</th><th>Status</th></tr></thead>
<tbody>{stage_rows}</tbody></table>

<h2>Takeover candidates ({len(tk_rows_data)})</h2>
<div class="legend">
  <span style="background:#ff5c5c">CONFIRMED</span>
  <span style="background:#ffb703;color:#000">POTENTIAL</span>
  <span style="background:#8b98a9">UNLIKELY</span>
</div>
<table style="margin-top:10px"><thead><tr>
<th>Subdomain</th><th>Vector</th><th>Provider</th><th>Confidence</th><th>Source</th><th>Proof</th>
</tr></thead>
<tbody>{tk_html_rows or "<tr><td class='mut' colspan='6'>none</td></tr>"}</tbody></table>
<p class="sub">Proof bundles: <code>{html.escape(str(proof_dir))}</code></p>

<h2>Nuclei takeover scan ({len(nuclei_tk)})</h2>
<table><thead><tr><th>Finding</th></tr></thead>
<tbody>{nuclei_rows or "<tr><td class='mut'>none</td></tr>"}</tbody></table>

<h2>WHOIS highlights</h2>
{scroll(whois, 200)}

<h2>Live hosts ({len(live)})</h2>
<table><thead><tr><th>Code</th><th>URL</th><th>Title</th><th>Tech</th></tr></thead>
<tbody>{live_rows or "<tr><td class='mut' colspan='4'>none</td></tr>"}</tbody></table>

<h2>Open ports / services ({len(ports)})</h2>
<table><thead><tr><th>Port / service</th></tr></thead>
<tbody>{port_rows or "<tr><td class='mut'>none</td></tr>"}</tbody></table>

<h2>Nikto highlights ({len(nikto)})</h2>
<ul class="findings">{nikto_rows or "<li class='mut'>none</li>"}</ul>

<h2>Historic URLs with parameters ({len(params)})</h2>
{scroll(params, 380)}

<h2>Subdomains ({len(subs)})</h2>
{scroll(subs, 340)}

<p class="sub">Full URL list ({len(urls)}): <code>{html.escape(str(data / 'urls.txt'))}</code></p>
</div></body></html>"""

(out / "report.html").write_text(doc)
PY

  if [ -f "$OUT/report.html" ]; then ok "html report -> $OUT/report.html"
  else warn "html render failed (see $LOGFILE)"; fi

  # ---- JSON report ----
  RECON_TARGET="$TARGET" RECON_OUT="$OUT" RECON_DATA="$DATA" \
  RECON_STAGES="$STAGES_DIR" RECON_VERSION="$VERSION" \
  RECON_STAGE_NAMES="${STAGE_NAMES[*]}" RECON_LOGFILE="$LOGFILE" \
  python3 - <<'PYJSON' 2>>"$LOGFILE"
import os, json, csv, datetime
from pathlib import Path

target  = os.environ["RECON_TARGET"]
out     = Path(os.environ["RECON_OUT"])
data    = Path(os.environ["RECON_DATA"])
stages  = Path(os.environ["RECON_STAGES"])
version = os.environ.get("RECON_VERSION", "")
names   = os.environ.get("RECON_STAGE_NAMES", "").split()
logfile = os.environ.get("RECON_LOGFILE", "")

def rd(p):
    try:
        return [l for l in Path(p).read_text(errors="replace").splitlines() if l.strip()]
    except Exception:
        return []

def done(name):
    return (out / "state" / f"{name}.done").exists()

tk_rows = []
tk_tsv = stages / "08_merge_takeover" / "merged_candidates.tsv"
if tk_tsv.exists():
    try:
        with open(tk_tsv, newline="", errors="replace") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                tk_rows.append(row)
    except Exception:
        pass

report = {
    "tool": "recon.sh",
    "version": version,
    "target": target,
    "generated_at": datetime.datetime.now().astimezone().isoformat(),
    "output_dir": str(out),
    "log_file": str(logfile),
    "stages": [{"index": i+1, "name": n, "done": done(n)} for i, n in enumerate(names)],
    "summary": {
        "subdomains": len(rd(data / "all_subs.txt")),
        "live_hosts": len(rd(data / "live_hosts.txt")),
        "urls": len(rd(data / "urls.txt")),
        "url_params": len(rd(data / "urls_params.txt")),
        "open_ports": len(rd(data / "open_ports.txt")),
        "takeover_candidates": len(tk_rows),
        "takeover_scan_hits": len(rd(stages / "13_takeovers" / "takeovers.txt")),
    },
    "whois_summary": rd(data / "whois_summary.txt"),
    "subdomains": rd(data / "all_subs.txt"),
    "live_hosts": rd(data / "live.txt"),
    "open_ports": rd(data / "open_ports.txt"),
    "takeover_candidates": tk_rows,
    "takeover_scan_hits_detail": rd(stages / "13_takeovers" / "takeovers.txt"),
    "web_misconfig_highlights": [l for l in rd(stages / "14_webmisconfig" / "nikto.txt") if l.startswith("+")][:200],
    "artifacts": {
        "report_md": str(out / "report.md"),
        "report_html": str(out / "report.html"),
        "report_json": str(out / "report.json"),
        "log_dir": str(out / "logs"),
        "recon_log": str(out / "logs" / "recon.log"),
        "data_dir": str(data),
        "stages_dir": str(stages),
    },
}
(out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
PYJSON

  if [ -f "$OUT/report.json" ]; then ok "json report -> $OUT/report.json"
  else warn "json render failed (see $LOGFILE)"; fi
}

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
info "${C_B}doo recon v$VERSION${C_RESET} target=${C_B}$TARGET${C_RESET} out=$OUT"
START_TS=$(date +%s)

for i in "${!STAGE_NAMES[@]}"; do
  idx=$((i+1))
  name="${STAGE_NAMES[$i]}"
  fn="${STAGE_FUNCS[$i]}"
  dirnum=$(printf '%02d' "$idx")
  SDIR="$STAGES_DIR/${dirnum}_${name}"

  [ "$idx" -lt "$FROM" ] && continue
  [ "$idx" -gt "$TO" ]   && continue

  case ",$SKIP," in *",$name,"*) info "stage $idx ($name): skipped (--skip)"; continue ;; esac

  if is_done "$name" && [ "$FORCE" -eq 0 ]; then
    ok "stage $idx ($name): already done, skipping (use --force to rerun)"
    continue
  fi

  mkdir -p "$SDIR"
  rm -f "$STATE/$name.done"
  info "${C_B}===== Stage $idx: $name =====${C_RESET}"
  t0=$(date +%s)
  "$fn"
  t1=$(date +%s)
  mark_done "$name"
  ok "stage $idx ($name) finished in $((t1-t0))s"
done

END_TS=$(date +%s)
info "All requested stages complete in $((END_TS-START_TS))s"
info "Reports: $OUT/report.md | $OUT/report.html | $OUT/report.json"
info "Logs: $LOGDIR"
info "Proofs: $STAGES_DIR/09_takeover_proof/proofs/INDEX.md"