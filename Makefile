.PHONY: build install clean tidy run lint test

GO      ?= go
BIN     := bin/hrs
INSTALL ?= $(HOME)/.local/bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.2.0)
LDFLAGS := -s -w -X main.version=$(VERSION)

build:
	mkdir -p bin
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN) .

install: build
	mkdir -p $(INSTALL)
	install -m755 $(BIN) $(INSTALL)/hrs

clean:
	rm -rf bin

tidy:
	$(GO) mod tidy

lint:
	golangci-lint run ./...

test:
	$(GO) test -race ./...

run:
	$(GO) run . search "Apache 2.4.49"
