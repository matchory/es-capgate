# Every target CI runs is here, with the same tool versions: `make check`
# before pushing runs what the pull request will.

BINARY  := es-capgate
VERSION ?= $(shell scripts/version.sh 2>/dev/null || echo dev)
GOOS    ?= $(shell go env GOOS)
GOARCH  ?= $(shell go env GOARCH)
LDFLAGS := -s -w -X main.version=$(VERSION)

# golangci-lint is not a go.mod tool: its dependencies would constrain ours.
# go run at a fixed version keeps local runs on the version CI uses.
GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT ?= go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
ACTIONLINT    ?= go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
# zizmor is a Rust tool; CI installs 1.33.1 with pipx (ci.yml). Install it with pipx, uvx or brew.
ZIZMOR        ?= zizmor

FUZZTIME ?= 1m

.PHONY: all build test cover lint lint-go fmt vuln fuzz deb check clean

all: build

## build: static binary for GOOS/GOARCH in dist/
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
		-o dist/$(BINARY)-$(GOOS)-$(GOARCH) ./cmd/$(BINARY)

## test: unit and end-to-end tests with the race detector
test:
	go tool gotestsum --format testname -- -race -cover ./...

## cover: coverage report in coverage.html
cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

## lint: Go code, workflows
lint: lint-go
	$(ACTIONLINT)
	$(ZIZMOR) --pedantic .github/workflows

## lint-go: Go code only
lint-go:
	$(GOLANGCI_LINT) run $(GOLANGCI_LINT_FLAGS) ./...

## fmt: format Go code in place
fmt:
	$(GOLANGCI_LINT) fmt ./...

## vuln: fail on a reachable known vulnerability
vuln:
	go tool govulncheck ./...

## fuzz: run each fuzz target for FUZZTIME
fuzz:
	go test -run '^$$' -fuzz '^FuzzResolve$$' -fuzztime $(FUZZTIME) ./internal/capgate

## deb: Debian package for GOARCH around the Linux binary build makes
deb: GOOS := linux
deb: build
	ARCH=$(GOARCH) VERSION=$(patsubst v%,%,$(VERSION)) go tool nfpm package \
		--packager deb --config nfpm.yaml --target dist/

## check: everything CI gates on
check: lint test vuln

clean:
	rm -rf dist coverage.out coverage.html
