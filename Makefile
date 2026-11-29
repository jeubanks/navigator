BINARY  := nav$(if $(filter Windows_NT,$(OS)),.exe,)
PKG     := github.com/jeubanks/navigator
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: all ci build collectors pack test race cover lint fmt tidy run clean help

all: lint test build ## Lint, test and build

build: collectors ## Build bin/nav with the nav-collector builds embedded
	CGO_ENABLED=0 go build -trimpath -tags embedcollector -ldflags '$(LDFLAGS)' -o bin/$(BINARY) ./cmd/nav

collectors: ## Build nav-collector for linux amd64 and arm64 into pkg/collector/builds/files
	go run ./pkg/collector/builds/gen.go -version $(VERSION) -commit $(COMMIT)

pack: ## Build nav-collector for amd64, arm64 and ppc64le and a signed pack in dist/ (needs NAV_COLLECTOR_SIGNING_KEY)
	mkdir -p dist
	go run ./pkg/collector/builds/gen.go -all -version $(VERSION) -commit $(COMMIT) -out dist/collectors \
		-pack dist/nav-collectors_$(VERSION).tar.gz -sign-key env:NAV_COLLECTOR_SIGNING_KEY

test: ## Run unit tests
	go test ./...

race: ## Run unit tests with the race detector
	go test -race ./...

cover: ## Run tests with coverage report
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint: ## Run golangci-lint
	golangci-lint run ./...

ci: ## Local gate before anything lands on develop: tests, then lint as Linux, macOS and Windows
	go test ./...
	for os in linux darwin windows; do echo "lint GOOS=$$os"; GOOS=$$os golangci-lint run ./... || exit 1; done

fmt: ## Format code
	gofmt -s -w .

tidy: ## Tidy go.mod
	go mod tidy

run: build ## Build and run with ARGS="..."
	./bin/$(BINARY) $(ARGS)

clean: ## Remove build output
	rm -rf bin dist coverage.out pkg/collector/builds/files

help: ## Show targets
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-8s %s\n", $$1, $$2}'
