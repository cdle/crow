GO ?= go
GOFMT ?= $(shell $(GO) env GOROOT)/bin/gofmt
LDFLAGS ?= -s -w
TAGS ?= with_gvisor

.PHONY: build test race vet fmt fmt-check check clean

build:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -tags="$(TAGS)" -trimpath -ldflags="$(LDFLAGS)" -o bin/crow ./cmd/crow

test:
	$(GO) test -tags="$(TAGS)" ./...

race:
	$(GO) test -tags="$(TAGS)" -race ./...

vet:
	$(GO) vet -tags="$(TAGS)" ./...

fmt:
	$(GOFMT) -w .

fmt-check:
	@output="$$($(GOFMT) -l .)"; \
	if [ -n "$$output" ]; then \
		printf '%s\n' "$$output"; \
		exit 1; \
	fi

check: fmt-check vet test

clean:
	rm -rf bin dist coverage.out coverage.html
