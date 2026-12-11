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

# Refresh api/openapi.json from the public API docs. Review the diff before regenerating.
spec:
	curl -fsSL $(API_SPEC_URL) | jq . > api/openapi.json

# Regenerate the platform API client from api/openapi.json, limited to api/paths.txt.
generate:
	@which jq > /dev/null || (echo "jq not found. Run 'nix develop' or install it manually." && exit 1)
	mkdir -p .tmp
	jq --rawfile paths api/paths.txt -f api/downgrade.jq api/openapi.json > .tmp/openapi.3.0.json
	$(OAPI_CODEGEN) -config internal/platformapi/oapi-codegen.yaml -o .tmp/client.oapi.go .tmp/openapi.3.0.json
	{ printf '//go:build !test\n\n'; cat .tmp/client.oapi.go; } > $(GENERATED_CLIENT)

# Regenerate the CLI reference in docs/cli from the command definitions.
docs:
	go run ./internal/docgen -out ./docs/cli -format markdown

.PHONY: default ci build test lint dependencies-analyze spec generate docs
