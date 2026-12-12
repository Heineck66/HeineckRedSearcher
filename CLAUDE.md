# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Run

```bash
make build          # builds bin/hrs
make install        # installs to ~/.local/bin/hrs (override with INSTALL=...)
make tidy           # go mod tidy
make clean          # removes bin/
```

## Testing

```bash
go test ./...                    # run all tests
go test -run TestName ./internal/search  # single test
```

Use table-driven tests with subtests (`t.Run`). Test files go next to the code they test.

## Code Style

- Go standard formatting (gofmt/goimports) — no extra config
- Conventional commits: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`
- Lint with `golangci-lint run ./...` before committing (falls back to `go vet ./...` if not installed)

## Architecture

All search sources implement the `Source` interface in `internal/search/source.go`. The aggregator (`aggregator.go`) fans out queries to all sources concurrently using goroutines and collects results deterministically.

To add a new source: implement `Source` interface → register in `main.go` (`buildSources`, `validSourceNames`, and `freeSourceNames` if API-free) → update tests and docs.

## Environment Variables

Prefix: `HRS_`. Config file: `~/.config/heineck-red-searcher/config.yaml`. Env vars override file values.

- `HRS_NVD_API_KEY` — NIST NVD API key (optional, increases rate limit; sent via `apiKey` header)
- `HRS_GITHUB_TOKEN` — GitHub PAT (optional; falls back to `GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`)
- `HRS_GOOGLE_API_KEY` — Google Custom Search key (required for Google source)
- `HRS_GOOGLE_CSE_ID` — Google CSE ID (required for Google source)

## Dependencies

- ExploitDB source requires `searchsploit` in PATH (install `exploitdb` package)
- Sources degrade gracefully — missing tools/keys produce warnings, other sources still run
