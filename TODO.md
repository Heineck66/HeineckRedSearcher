# HeineckRedSearcher — Roadmap

## v0.1 (current)

- [x] CLI with Cobra (`search`, `cve`, `version` commands)
- [x] ExploitDB source via local `searchsploit --json`
- [x] NVD source via NIST API v2.0 (keyword + CVE ID lookup)
- [x] GitHub source via REST API (PoC repo search sorted by stars)
- [x] Google source via Custom Search API
- [x] Parallel search across all sources (goroutines)
- [x] Severity color-coded table output (lipgloss)
- [x] JSON output (`--json`)
- [x] Verbose mode (`--verbose`)
- [x] Source filtering (`--source nvd,github`)
- [x] Config via env vars (`HRS_*`) and YAML file
- [x] Graceful degradation (missing tools/keys show warnings, other sources still work)

## v0.2 — API-free alternatives

Reduce setup friction. All sources should work out of the box with zero API keys.

- [x] NVD alternative: cve.circl.lu API (no key, no rate limit hassle)
- [ ] NVD alternative: local CVE database dump (offline search, fastest possible)
- [x] GitHub alternative: `gh` CLI passthrough (uses existing `gh auth` — no token setup)
- [ ] GitHub alternative: GitLab search API (no auth for public projects)
- [ ] Google alternative: DuckDuckGo scraping (no API key, no daily limit)
- [ ] Google alternative: SearXNG self-hosted instance support
- [ ] Google alternative: Bing Web Search free tier
- [x] Make `--source` accept aliases: `hrs search --source all-free "query"` (skip key-gated sources)

## v0.3 — More sources

- [ ] Packet Storm Security (packetstormsecurity.com)
- [ ] Vulners.com API (aggregates NVD, ExploitDB, and more)
- [x] CISA Known Exploited Vulnerabilities (KEV) catalog
- [ ] HackerOne disclosed reports (public API)
- [ ] Shodan (host/service info, requires API key)
- [ ] Metasploit module search (local `msfconsole` or GitHub raw search)

## v0.4 — Output and UX improvements

- [ ] Result deduplication across sources (same CVE from NVD + ExploitDB)
- [ ] Result caching (avoid re-querying same term within a session)
- [ ] Saved searches / search history
- [ ] Export results to markdown file (`--output report.md`)
- [ ] Export results to CSV (`--output results.csv`)
- [ ] Pager support for long result lists (less/bat integration)
- [ ] Shell completions install target (bash, zsh, fish)

## v1.0 — TUI mode (Bubble Tea)

Interactive terminal UI for longer research sessions.

- [ ] Live search with results updating as sources respond
- [ ] Result detail panel (full CVE description, references, CVSS breakdown)
- [ ] Source toggle sidebar (enable/disable sources on the fly)
- [ ] Fuzzy filter over results
- [ ] Keyboard shortcuts for copying URLs, opening in browser
- [ ] Saved search tabs
- [ ] Search history with recall

## v2.0 — Web UI (Gin)

Local web interface for team use or browser-based workflow.

- [ ] REST API backend (Gin)
- [ ] Search endpoint: `GET /api/search?q=Apache+2.4.49&sources=nvd,github`
- [ ] CVE detail endpoint: `GET /api/cve/CVE-2021-41773`
- [ ] Simple HTML/JS frontend
- [ ] WebSocket for live result streaming
- [ ] Shareable result links (local only)

## Ideas (unscheduled)

- [ ] Auto-detect software/version from nmap XML output (`hrs import nmap scan.xml`)
- [ ] Integration with Obsidian/markdown note-taking (append results to a note)
- [ ] Exploit download (`hrs fetch 50383` downloads ExploitDB entry to current dir)
- [ ] Side-by-side comparison of two software versions
- [ ] Plugin system for custom sources
- [ ] Notify on new CVEs for watched software (background daemon / cron)
