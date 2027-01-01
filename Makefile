APP=easyagw
BIN_DIR=bin
CMD=./cmd/twag
MODULE=github.com/vectorcore/twag
GOCACHE?=$(HOME)/.cache/easyagw-gocache
GOENV=GOCACHE=$(GOCACHE)
VERSION?=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT?=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE?=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS=-X $(MODULE)/internal/buildinfo.Version=$(VERSION) -X $(MODULE)/internal/buildinfo.Commit=$(COMMIT) -X $(MODULE)/internal/buildinfo.Date=$(BUILD_DATE)

.PHONY: build tidy test vet fmt fmt-check staticcheck vuln check clean install

build:
	$(GOENV) go build -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(APP) $(CMD)

tidy:
	$(GOENV) go mod tidy

test:
	$(GOENV) go test -race -p 1 ./...

vet:
	$(GOENV) go vet ./...

# Our Go files, never vendored third-party code (not ours to format).
GOFMT_DIRS := $(shell find . -type f -name '*.go' -not -path '*/vendor/*' -printf '%h\n' | sort -u)

fmt:
	gofmt -w $(GOFMT_DIRS)

fmt-check:
	@out="$$(gofmt -l $(GOFMT_DIRS))"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

staticcheck:
	staticcheck ./...

vuln:
	govulncheck ./...

# check = everything CI runs
check: fmt-check vet staticcheck test vuln

clean:
	go clean -cache
	$(RM) $(BIN_DIR)/$(APP)

install: build
	install -d /opt/easyagw/bin
	install -d /etc/easyagw
	install -d /var/log/easyagw
	install -m 0755 $(BIN_DIR)/$(APP) /opt/easyagw/bin/$(APP)
