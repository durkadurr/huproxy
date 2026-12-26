.DEFAULT_GOAL := help

# Image name and tag. TAG is YYYY.MM.DD-<short commit> and the binaries
# report VERSION as their version. Every part can be overridden. REGISTRY
# and OWNER are empty, so the image stays local until they are set, for
# example REGISTRY=ghcr.io OWNER=<your name>.
DATE        ?= $(shell date +%Y.%m.%d)
DATE        := $(DATE)
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
COMMIT      := $(COMMIT)
FULL_COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
REGISTRY    ?=
OWNER       ?=
PROJECT     ?= huproxy
TAG         ?= $(DATE)-$(COMMIT)
VERSION     ?= $(TAG)
IMAGE       ?= $(if $(REGISTRY),$(REGISTRY)/)$(if $(OWNER),$(OWNER)/)$(PROJECT):$(TAG)
PLATFORM    ?= linux/amd64
BINDIR      ?= bin
LDFLAGS     := -trimpath -ldflags "-X github.com/ThomasHabets/huproxy/lib.releaseVersion=$(VERSION) -X github.com/ThomasHabets/huproxy/lib.releaseCommit=$(FULL_COMMIT) -s -w"

.PHONY: help build test lint check docker-build docker-push docker-tag docker-run check-clean clean

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "Usage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build huproxy, huproxyclient and huproxy-keygen into $(BINDIR)/
	@mkdir -p $(BINDIR)
	CGO_ENABLED=0 go build $(LDFLAGS) -o $(BINDIR)/ ./cmd/huproxy ./cmd/huproxyclient ./cmd/huproxy-keygen

test: ## Run the test suite
	go test -count=1 ./...

lint: ## Check formatting and run go vet
	test -z "$$(gofmt -l .)"
	go vet ./...

check: lint test ## Run lint and tests

# The tag names a commit, so the image must contain exactly that commit.
check-clean: ## Fail if the working tree has uncommitted changes
ifneq ($(ALLOW_DIRTY),1)
	@if [ -n "$$(git status --porcelain)" ]; then \
		echo "Uncommitted changes; commit them or set ALLOW_DIRTY=1." >&2; \
		git status --short >&2; \
		exit 1; \
	fi
endif

docker-build: check-clean ## Build $(IMAGE)
	docker build --pull --platform $(PLATFORM) \
		--build-arg VERSION=$(VERSION) \
		--build-arg RELEASE_COMMIT=$(FULL_COMMIT) \
		-t $(IMAGE) .

docker-push: docker-build ## Push $(IMAGE), with REGISTRY and OWNER set
	@$(if $(REGISTRY),,$(error REGISTRY is not set, for example make docker-push REGISTRY=ghcr.io OWNER=<your name>))
	docker push $(IMAGE)

docker-tag: ## Print the image name and tag
	@echo $(IMAGE)

docker-run: ## Run $(IMAGE) on 127.0.0.1:8086
	docker run --rm -p 127.0.0.1:8086:8086 $(IMAGE)

clean: ## Remove local build artifacts
	rm -rf $(BINDIR)
