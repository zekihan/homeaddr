GO ?= go
VERSION := $(shell cat VERSION)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build fmt lint test test/race audit container-test
build:
	mkdir -p dist
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/homeaddr ./cmd/homeaddr
fmt:
	gofmt -w cmd internal
lint:
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; exit 1)
	golangci-lint run
test:
	$(GO) test -count=1 ./...
test/race:
	$(GO) test -race -count=1 ./...
audit: lint test test/race
	$(GO) mod verify
container-test:
	docker build -t homeaddr:test .
	docker run --rm homeaddr:test -version
	test "$$(docker inspect --format '{{.Config.User}}' homeaddr:test)" = 65532:65532
