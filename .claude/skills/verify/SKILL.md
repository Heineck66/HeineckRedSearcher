---
name: verify
description: Run Go vet, build, and tests to validate changes before committing.
---

Run the following checks in order. Stop at the first failure and report the issue.

1. `golangci-lint run ./...` — static analysis and lint (fall back to `go vet ./...` if not installed)
2. `go build -o /dev/null .` — confirm it compiles
3. `go test ./...` — run all tests (if any exist)

If all pass, report success. If tests don't exist yet for changed packages, note which packages need tests.
