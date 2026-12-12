# HeineckRedSearcher (hrs)

CLI tool for searching exploits, CVEs, and vulnerability data across multiple security sources in parallel. Built for use during OSCP, HTB, and THM boxes when you need quick answers.

## Quick start

```bash
git clone https://github.com/Heineck66/HeineckRedSearcher.git
cd HeineckRedSearcher
make build
./bin/hrs search "Apache 2.4.49"
```

Requires Go 1.24+.

## Usage

```bash
# Search default sources
./bin/hrs search "Apache 2.4.49"

# Search all API-free sources (skips key-gated Google)
./bin/hrs search --source all-free "Apache 2.4.49"

# Search specific source
./bin/hrs search --source nvd "ProFTPD 1.3.5"
./bin/hrs search --source exploitdb "EternalBlue"
./bin/hrs search --source github "vsftpd 2.3.4"
./bin/hrs search --source kev "Apache"
./bin/hrs search --source circl "apache/http_server"

# Look up a specific CVE (NVD by default, or --all across free sources)
./bin/hrs cve CVE-2021-41773
./bin/hrs cve --all CVE-2021-41773

# JSON output (pipe to jq; warnings go to stderr)
./bin/hrs search --json "vsftpd 2.3.4" | jq .

# Verbose output (full descriptions, CVEs, local paths)
./bin/hrs search -v "Apache 2.4.49"

# Limit results per source and set custom timeout
./bin/hrs search -n 5 -t 60s "OpenSSH 7.2"

# Combine flags
./bin/hrs search --source nvd,kev,github --json "OpenSSH 7.2"
```

## Sources

| Source | Method | API key | Notes |
|--------|--------|:---:|-------|
| ExploitDB | Local `searchsploit` | No | Fastest source. Requires `exploitdb` package |
| NVD | NIST API v2.0 | Optional (free) | Returns CVEs with CVSS v4/v3/v2 scores. Key raises rate limit |
| GitHub | REST API | Optional (free) | Finds PoC repos sorted by stars. Falls back to `GH_TOKEN`/`GITHUB_TOKEN`/`gh auth token` |
| CISA KEV | CISA JSON feed (`kev`) | No | Actively exploited CVEs, cached locally for 12h |
| CIRCL | cve.circl.lu CVE 5.0 (`circl`) | No | Free CVE ID and `vendor/product` lookup |
| Google | Custom Search API | Required (free tier) | 100 free queries/day. Requires API key + CSE ID |

## Setup

### ExploitDB (recommended)

```bash
# Arch Linux
sudo pacman -S exploitdb

# Kali / Debian
sudo apt install exploitdb
```

No configuration needed. `searchsploit` must be in PATH.

### NVD API key (optional, free)

Raises rate limit from 5 to 50 requests per 30 seconds.

1. Go to https://nvd.nist.gov/developers/request-an-api-key
2. Enter your email, receive the key instantly
3. Set the environment variable:

```bash
export HRS_NVD_API_KEY="your-key-here"
```

### GitHub token (optional, free)

Raises rate limit from 10 to 30 requests per minute.

1. Go to GitHub Settings > Developer Settings > Personal Access Tokens
2. Create a token with no scopes (public repo search needs zero permissions)
3. Set the environment variable:

```bash
export HRS_GITHUB_TOKEN="your-token-here"
```

### Google Custom Search (optional, free tier)

100 free queries/day.

1. Create a project in Google Cloud Console
2. Enable the Custom Search API
3. Create a search engine at https://programmablesearchengine.google.com
4. Set both environment variables:

```bash
export HRS_GOOGLE_API_KEY="your-key"
export HRS_GOOGLE_CSE_ID="your-cse-id"
```

### Config file (alternative to env vars)

Create `~/.config/heineck-red-searcher/config.yaml`:

```yaml
nvd_api_key: "your-key"
github_token: "your-token"
google_api_key: "your-key"
google_cse_id: "your-cse-id"

default_sources:
  - exploitdb
  - nvd
  - github
  - kev
  - google

max_results_per_source: 15
```

Environment variables (`HRS_*`) override config file values.

## Project structure

```
HeineckRedSearcher/
  main.go                     # Cobra CLI — root, search, cve, version commands
  go.mod / go.sum
  Makefile
  LICENSE
  internal/
    search/
      source.go               # Source interface, Result type, Severity enum
      aggregator.go           # Concurrent fan-out and deterministic sorting
      exploitdb.go            # searchsploit provider (local exec)
      nvd.go                  # NVD API v2.0 provider (HTTP)
      github.go               # GitHub search API provider (HTTP)
      kev.go                  # CISA KEV catalog provider (HTTP + 12h cache)
      circl.go                # CIRCL CVE 5.0 provider (HTTP)
      google.go               # Google Custom Search API provider (HTTP)
    config/
      config.go               # Viper config loading + env/gh token fallback
    output/
      output.go               # lipgloss table/verbose rendering + JSON output
```

## Build

```bash
make build       # builds to bin/hrs
make install     # installs to ~/.local/bin/hrs
make test        # runs go test -race ./...
make clean       # removes bin/
make tidy        # go mod tidy
```

## Roadmap

See [TODO.md](TODO.md) for the full roadmap.

## License

[MIT](LICENSE)
