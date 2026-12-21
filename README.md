# doo

**DNS Recon Orchestrator**

`doo` is a menu-driven CLI recon tool for **authorized** DNS and web reconnaissance. It runs staged, resumable scans with live progress, preflight checks, and clean report output — so you can launch recon from one command and pick up where you left off.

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

- **Interactive menu** — set target, scan type, and intensity from a simple CLI UI.
- **Direct CLI mode** — run a scan in one command: `doo example.com`.
- **15 staged modules** — whois, DNS, fingerprinting, subdomains, resolving, takeover checks, live probing, URL collection, ports, templates, web misconfig, and reporting.
- **Resumable scans** — completed stages are tracked in `state/` and skipped automatically (use `--force` to rerun).
- **Live progress UI** — per-stage progress bar and percentage with logs saved to disk (no raw tool spam in terminal).
- **Preflight checks** — verifies required/optional modules before a scan and reports what is missing.
- **Auto setup helpers** — installer adds `doo` to PATH, installs dependencies, sets up dnsReaper venv, and verifies the environment.
- **Structured output** — per-target folder with reports, logs, raw stage data, and state.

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
git clone https://github.com/<your-username>/doo.git
cd doo
chmod +x install.sh
```

### 2. Automated install (recommended)

```bash
./install.sh
```

What the installer does by default:

- Installs `doo` to `~/.local/bin/doo`
- Adds `~/.local/bin` and `~/go/bin` to your shell PATH (`.bashrc` / `.zshrc`)
- Installs system packages via `apt` (python, git, curl, jq, dnsutils, whois, nmap, whatweb, nikto, dnsrecon, amass, golang-go)
- Installs Go-based tools (subfinder, dnsx, httpx, nuclei, gau, waybackurls, subjack)
- Clones/updates `dnsReaper` to `~/tools/dnsReaper` and creates its Python venv
- Verifies installed tools and runs `doo --check`

After install, open a new terminal and run:

```bash
doo
```

If your current shell cannot find `doo` yet:

```bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
doo
```

### Installer options

```bash
./install.sh --deps         # install doo + dependencies (default)
./install.sh --no-deps      # install doo only
./install.sh --system       # also install /usr/local/bin/doo (uses sudo)
./install.sh --no-verify    # skip post-install verification
```

### Legacy/manual dependency script

```bash
./scripts/install-tools.sh
```

This is a compatibility wrapper that runs `./install.sh --deps`.

---

## Quick start

```bash
# Interactive menu
doo

# Verify modules/tools
doo --check

# List scan stages
doo --list

# Run a scan directly (preflight + progress UI)
doo example.com

# Run a specific stage range
doo example.com --from 1 --to 5

# Force rerun into a custom output folder
doo example.com -o example.com --force
```

---

## Usage

### Interactive menu

Run `doo` with no arguments to open the menu:

```bash
doo
```

Menu options include:

- Run scan (uses selected intensity profile)
- Custom stage range
- Pick specific stages
- Resume existing scan
- Set target / scan type / intensity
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
    --list         List stages
-q, --quiet        Less console output
-h, --help         Show help
```

Examples:

```bash
doo example.com
doo https://example.com --from 4 --to 10
doo 10.10.10.10 --skip subjack,dnsreaper,ports
doo example.com --force -o recon_example
```

---

## Scan stages

`doo` runs the following staged pipeline (resumable):

| # | Stage | What it does |
|---|-------|--------------|
| 1 | `whois` | WHOIS lookup and summary |
| 2 | `dns` | DNS records / DNS enumeration |
| 3 | `fingerprint` | Web technology fingerprinting |
| 4 | `subdomains` | Passive subdomain collection |
| 5 | `resolve` | Resolve discovered subdomains |
| 6 | `takeover-a` | Subdomain takeover check (subjack) |
| 7 | `takeover-b` | Subdomain takeover check (dnsReaper) |
| 8 | `merge-takeover` | Merge takeover findings |
| 9 | `takeover-proof` | Collect takeover proof/evidence bundle |
| 10 | `live-probe` | Probe live hosts/services |
| 11 | `url-collect` | Collect historical URLs/endpoints |
| 12 | `port-scan` | Port scanning |
| 13 | `template-scan` | Template-based checks (nuclei) |
| 14 | `web-misconfig` | Web misconfiguration scan (nikto) |
| 15 | `report` | Build final reports |

---

## Intensity profiles

- `quick`  - fast/light profile (`1-5,10,15`)
- `normal` - full staged scan (`1-15`, default)
- `insane` - full staged scan (`1-15`) with `--force` rerun behavior

Scan type options in the menu:

- `auto` - domain/URL/IP as entered
- `web`  - web target (strips scheme/path)
- `ip`   - IP target

---

## Output

Each run writes to a target-named directory (or `-o` path):

```text
<target>/
  report.md
  report.html
  report.json
  logs/
    recon.log
    doo_run.log
  data/
  stages/
  state/
```

- `report.*` — final scan reports
- `logs/` — execution logs
- `data/` — consolidated outputs used by later stages
- `stages/` — raw per-stage artifacts
- `state/` — `.done` markers for resume support

---

## Configuration

`doo` supports a few environment variables for tool locations:

```bash
export DNSREAPER_DIR="$HOME/tools/dnsReaper"   # dnsReaper repo path (contains main.py)
export SUBJACK_BIN="$HOME/go/bin/subjack"      # custom subjack binary path
```

The installer also respects:

```bash
PREFIX=$HOME/.local TOOLS_DIR=$HOME/tools ./install.sh
```

---

## Legal

Use this tool only for legal, authorized security testing and educational purposes. Do not scan targets without permission.

## License

MIT License. See [LICENSE](LICENSE).
