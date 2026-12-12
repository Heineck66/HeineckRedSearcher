---
name: add-source
description: Guided workflow for implementing a new search source following the Source interface pattern.
disable-model-invocation: true
---

Add a new search source to HeineckRedSearcher. Use $ARGUMENTS as the source name/description.

## Steps

1. Create `internal/search/<source_name>.go` implementing the `Source` interface from `source.go`:
   - `Name() string`
   - `Search(ctx context.Context, query string, maxResults int) ([]Result, error)`

2. Follow the patterns in existing sources (exploitdb.go, nvd.go, github.go, google.go):
   - Use context for cancellation/timeout
   - Return structured `Result` values with severity when available
   - Handle missing credentials gracefully (return descriptive error, don't panic)
   - Add any new config keys to `internal/config/config.go` with `HRS_` env var prefix

3. Register the source in `main.go` (`buildSources`, `validSourceNames`, and `freeSourceNames` if no API key is required)

4. Update the `--source` flag help text in `main.go`

5. Create `internal/search/<source_name>_test.go` with table-driven tests

6. Update README.md's source table and CLAUDE.md's env vars section if new keys are needed

7. Run `/verify` to confirm everything compiles and passes
