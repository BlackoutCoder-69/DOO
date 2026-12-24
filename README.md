# doo

**DNS Recon Orchestrator** — Modular Engine

`doo` is a modular, menu-driven CLI recon tool for **authorized** DNS and web reconnaissance. It runs staged, resumable scans with 20 specialized modules, wildcard detection, cross-validation, risk scoring, and clean report output.

```
    /\     /\
  /  '---'  \
 |  (O) (O)  |
 |     v     |
  |  v v v  |
  |   v v   |
   \_______/
=====m===m=====
```

> **Authorized use only.** Run `doo` only against systems you own or have explicit written permission to test. You are responsible for staying within scope.

---

## Features

- **20 modular stages** — each stage is an independent script in `modules/`
- **Multi-source subdomain enumeration** — subfinder, amass, crt.sh, SecurityTrails, VirusTotal, Shodan, Chaos, github-subdomains, brute-force (8+ sources)
- **Wildcard detection** — automatically detects and filters wildcard DNS to eliminate false positives
- **Full vulnerability scanning** — nuclei with all template categories (CVEs, exposures, misconfigs, panels, takeovers), not just takeovers
- **WAF/CDN detection** — wafw00f + header-based detection (Cloudflare, Akamai, CloudFront, Fastly, etc.)
- **JavaScript analysis** — extracts endpoints, API paths, and potential secrets/keys from JS files
- **Security header analysis** — checks HSTS, CSP, X-Frame-Options, CORS, and more
- **Sensitive path scanning** — probes for exposed `.env`, `.git/config`, backups, admin panels, Swagger, actuator endpoints
- **Screenshot capture** — gowitness/aquatone screenshots of live hosts
- **Port scanning on subdomains** — nmap on all discovered live IPs, not just the main target
- **Cross-validation & risk scoring** — correlates findings across all stages, assigns severity and risk score
- **Config file support** — API keys, threads, resolvers, wordlists via `config/doo.conf`
- **Interactive menu** — set target, scan type, and intensity from a CLI UI
- **Direct CLI mode** — run a scan in one command: `doo example.com`
- **Resumable scans** — completed stages are tracked and skipped automatically
- **Live progress UI** — per-stage progress bar with percentage
- **4 intensity profiles** — quick, normal, deep, insane
- **Structured output** — markdown, HTML dashboard with risk badge, and JSON reports

---

## Architecture

```
doo/
├── doo                # CLI frontend (menu + progress UI)
├── recon.sh           # Orchestrator (loads and runs modules)
├── lib/
│   └── core.sh        # Shared functions (logging, state, helpers)
├── config/
│   └── doo.conf       # Default config (API keys, threads, etc.)
├── modules/
│   ├── 01_whois.sh        # WHOIS + registrar extraction
│   ├── 02_dns.sh          # DNS records + zone transfer + SPF/DMARC
│   ├── 03_subdomains.sh   # Multi-source subdomain enumeration
│   ├── 04_wildcard.sh     # Wildcard detection + filtering
│   ├── 05_resolve.sh      # Multi-resolver DNS (A/AAAA/CNAME/MX/NS)
│   ├── 06_fingerprint.sh  # Tech fingerprinting (httpx + whatweb)
│   ├── 07_waf.sh          # WAF/CDN detection
│   ├── 08_takeover_a.sh   # subjack takeover check
│   ├── 09_takeover_b.sh   # dnsReaper takeover check
│   ├── 10_merge_takeover.sh  # Merge + cross-validate takeovers
│   ├── 11_takeover_proof.sh  # Proof bundle generation
│   ├── 12_live.sh         # HTTP probing (status, title, tech)
│   ├── 13_screenshot.sh   # Screenshot capture
│   ├── 14_urls.sh         # URL collection (gau, wayback, katana)
│   ├── 15_js_extract.sh   # JS endpoint + secret extraction
│   ├── 16_ports.sh        # Port scanning (main + subs)
│   ├── 17_vuln_scan.sh    # Full nuclei (CVEs, panels, exposures)
│   ├── 18_webmisconfig.sh # Nikto + security headers + paths
│   ├── 19_validate.sh     # Cross-validation + risk scoring
│   └── 20_report.sh       # MD + HTML + JSON reports
├── install.sh         # Installer
├── scripts/
│   └── install-tools.sh
├── LICENSE
└── .gitignore
```

---

## Requirements

- Linux (tested on Debian/Kali-style environments)
- Bash
- `python3`
- `sudo` for apt-based dependency install (not needed for `--no-deps`)

External recon modules are optional depending on the stages you run. `doo --check` shows what is ready/missing.

---

## Installation

### 1. Get the code

```bash
git clone https://github.com/BlackoutCoder-69/DOO.git
cd DOO
```

### 2. Automated install (recommended)

```bash
./install.sh
```

What the installer does by default:

- Installs `doo` to `~/.local/bin/doo` with all modules
- Creates user config at `~/.config/doo/doo.conf`
- Adds `~/.local/bin` and `~/go/bin` to your shell PATH
- Installs system packages via `apt`
- Installs Go-based tools (subfinder, dnsx, httpx, nuclei, katana, shuffledns, gau, waybackurls, subjack, hakrawler, gowitness)
- Installs pip tools (wafw00f)
- Clones/updates `dnsReaper` and creates its Python venv

After install:

```bash
doo
```

### Installer options

```bash
./install.sh --deps         # install doo + dependencies (default)
./install.sh --no-deps      # install doo only
./install.sh --system       # also install /usr/local/bin/doo (uses sudo)
./install.sh --no-verify    # skip post-install verification
```

---

## Quick start

```bash
# Interactive menu
doo

# Verify modules/tools
doo --check

# List scan stages
doo --list

# Run a full scan
doo example.com

# Run specific stages
doo example.com --from 1 --to 7

# Quick recon (core stages only)
doo example.com --skip wildcard,waf,takeover_a,takeover_b,merge_takeover,takeover_proof,screenshot,js_extract,vuln_scan,webmisconfig,validate

# Force rerun
doo example.com --force
```

---

## Usage

### Interactive menu

```bash
doo
```

Menu options:

- Run scan (uses intensity profile)
- Custom stage range
- Pick specific stages
- Resume existing scan
- Set target / scan type / intensity
- Configuration (API keys, threads)
- Check scan status
- Verify tools / modules (preflight)

### Direct mode

```bash
doo <target> [options]
```

Options:

```text
-o, --out DIR      Output directory (default: <target>)
    --from N       Start at stage N (inclusive)
    --to N         Stop after stage N (inclusive)
    --skip a,b     Comma-separated stage names to skip
    --force        Re-run stages even if marked done
-c, --config FILE  Config file
-q, --quiet        Less console output
-h, --help         Show help
```

---

## Scan stages (20)

| # | Stage | What it does |
|---|-------|--------------|
| 1 | `whois` | WHOIS lookup + registrar/NS/date extraction |
| 2 | `dns` | DNS records (A/AAAA/MX/TXT/NS/SOA/CNAME/SRV/CAA) + zone transfer + SPF/DMARC analysis |
| 3 | `subdomains` | Multi-source enumeration (8+ sources: subfinder, amass, crt.sh, APIs, brute-force) |
| 4 | `wildcard-filter` | Wildcard DNS detection + false positive filtering |
| 5 | `resolve` | Multi-resolver DNS (A/AAAA/CNAME/MX/NS) + dangling CNAME detection |
| 6 | `fingerprint` | Technology fingerprinting (httpx tech-detect + whatweb + header analysis) |
| 7 | `waf-detect` | WAF/CDN detection (wafw00f + header fingerprinting) |
| 8 | `takeover-a` | Subdomain takeover check (subjack, multi-vector) |
| 9 | `takeover-b` | Subdomain takeover check (dnsReaper) |
| 10 | `merge-takeover` | Merge + cross-validate + dedupe takeover findings |
| 11 | `takeover-proof` | Evidence bundle generation (DNS trace, HTTP, TLS, proof docs) |
| 12 | `live-probe` | HTTP probing with status codes, titles, tech detection |
| 13 | `screenshot` | Screenshot capture of live hosts (gowitness/aquatone) |
| 14 | `url-collect` | URL collection (gau, waybackurls, katana crawler) + JS/API/param extraction |
| 15 | `js-extract` | JavaScript endpoint + API path + secret/key extraction |
| 16 | `port-scan` | Port scanning on main target + all discovered subdomain IPs |
| 17 | `vuln-scan` | Full nuclei (takeovers, CVEs, exposed panels, misconfigs, exposures) |
| 18 | `web-misconfig` | Nikto + security headers + sensitive path probing + CORS check |
| 19 | `cross-validate` | Cross-validation of all findings with severity scoring |
| 20 | `report` | Markdown + HTML dashboard + JSON report with risk assessment |

---

## Intensity profiles

| Profile | Stages | Description |
|---------|--------|-------------|
| `quick` | Core only | Fast recon (skips takeover, screenshots, vuln scan, web misconfig) |
| `normal` | 1-20 | Full staged scan (default) |
| `deep` | 1-20 + APIs | Full scan with API key sources and brute-force |
| `insane` | 1-20 + force | Full scan with forced rerun of all stages |

---

## Configuration

Edit `~/.config/doo/doo.conf` or `config/doo.conf`:

```bash
# API keys for more subdomain sources
SECURITYTRAILS_API_KEY="your-key"
SHODAN_API_KEY="your-key"
VIRUSTOTAL_API_KEY="your-key"
CHAOS_API_KEY="your-key"
GITHUB_TOKEN="your-token"

# Performance
THREADS=50
DNS_THREADS=100
MAX_PARALLEL=4
RESOLVERS="8.8.8.8,8.8.4.4,1.1.1.1,1.0.0.1,9.9.9.9"

# Brute-force wordlist
WORDLIST="/path/to/wordlist.txt"

# Nuclei
NUCLEI_SEVERITY="info,low,medium,high,critical"

# Port scanning
NMAP_SCAN_SUBS=1
NMAP_MAX_HOSTS=25
```

---

## Output

```text
<target>/
  report.md              # Markdown report
  report.html            # HTML dashboard with risk badge
  report.json            # Machine-readable JSON
  logs/
    recon.log             # Execution log
    doo_run.log           # Progress log
  data/
    all_subs.txt          # Filtered subdomains
    all_subs_raw.txt      # Raw subdomains (pre-wildcard)
    wildcard_domains.txt  # Detected wildcards
    live_hosts.txt        # Live HTTP hosts
    urls.txt              # All collected URLs
    urls_params.txt       # URLs with parameters
    urls_js.txt           # JavaScript files
    urls_api.txt          # API endpoints
    js_secrets.txt        # Potential secrets in JS
    js_api_paths.txt      # API paths from JS
    open_ports.txt        # Open ports/services
    waf_results.txt       # WAF/CDN detection
    security_headers.txt  # Security header analysis
    sensitive_paths.txt   # Exposed sensitive paths
    validated_findings.json  # Cross-validated findings with risk score
  stages/                 # Per-stage raw artifacts
  state/                  # Resume markers
```

---

## Legal

Use this tool only for legal, authorized security testing and educational purposes. Do not scan targets without permission.

## License

MIT License. See [LICENSE](LICENSE).
