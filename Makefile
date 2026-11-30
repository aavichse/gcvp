GO ?= go
VERSION ?= 0.1.0-dev
BIN_DIR ?= bin
LDFLAGS := -X gc-virtual-patching/internal/buildinfo.Version=$(VERSION)

.PHONY: all build test vet fmt fmt-check smoke check clean help

all: build

build:
	mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/gvpd ./cmd/gvpd
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/gvpctl ./cmd/gvpctl

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

fmt-check:
	@test -z "$$(gofmt -l $$(find . -name '*.go' -not -path './vendor/*'))" || (echo 'Run make fmt'; exit 1)

smoke: build
	sh scripts/smoke-test.sh "$(BIN_DIR)" "$(VERSION)"

check: fmt-check vet test smoke

clean:
	rm -f $(BIN_DIR)/gvpd $(BIN_DIR)/gvpctl

help:
	@echo 'Targets: build test vet fmt fmt-check smoke check clean'
