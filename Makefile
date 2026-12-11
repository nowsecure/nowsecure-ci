NAME := nowsecure-ci
BIN  := ./bin/ns
EXE  := .

default: ci

ci: lint test dependencies-analyze

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN) $(EXE)

PACKAGES := $(shell go list ./...)

test:
	go run gotest.tools/gotestsum@latest --format testname $(PACKAGES)

LINTER_ARGS := "--fix"

lint:
	@which golangci-lint > /dev/null || (echo "golangci-lint not found. Run 'nix develop' or install it manually." && exit 1)
	golangci-lint run ${LINTER_ARGS} ./...

dependencies-analyze:
	which govulncheck || go install golang.org/x/vuln/cmd/govulncheck@latest
	govulncheck ./...

API_SPEC_URL   := https://api.nowsecure.com/docs/swagger/json
OAPI_CODEGEN   := go tool oapi-codegen
GENERATED_CLIENT := internal/platformapi/client.oapi.go

# Regenerate the platform API client from the public API spec, adjusted by api/overlay.yaml.
# The spec is fetched into .tmp/ and discarded; review the diff of the generated client.
generate:
	mkdir -p .tmp
	curl -fsSL $(API_SPEC_URL) -o .tmp/openapi.json
	$(OAPI_CODEGEN) -config internal/platformapi/oapi-codegen.yaml -o .tmp/client.oapi.go .tmp/openapi.json
	{ printf '//go:build !test\n\n'; cat .tmp/client.oapi.go; } > $(GENERATED_CLIENT)
	rm -f .tmp/openapi.json .tmp/client.oapi.go

# Regenerate the CLI reference in docs/cli from the command definitions.
docs:
	go run ./internal/docgen -out ./docs/cli -format markdown

.PHONY: default ci build test lint dependencies-analyze generate docs
