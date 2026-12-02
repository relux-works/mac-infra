.PHONY: help spec-sync spec-sync-dry-run vet test test-race build

GO ?= go

help:
	@echo "Mac Bastion targets:"
	@echo "  make spec-sync         Compile published Axiloom knowledge into .spec/ and commit --only -- .spec/"
	@echo "  make spec-sync-dry-run Run fail-closed Axiloom spec-sync sanitizer without writing"
	@echo "  make vet               Run go vet across root and sysadmin Go modules"
	@echo "  make test              Run confined Go unit tests (MAC_KEYVAULT_SKIP_KEYCHAIN=1)"
	@echo "  make test-race         Run race-enabled Go tests (offload heavy runs to secondary host)"
	@echo "  make build             Compile Go packages without overwriting Keychain-ACL binaries"

spec-sync:
	axiloom spec sync --commit

spec-sync-dry-run:
	axiloom spec sync --dry-run

vet:
	$(GO) vet ./...
	cd sysadmin && $(GO) vet ./...

test:
	MAC_KEYVAULT_SKIP_KEYCHAIN=1 $(GO) test -count=1 ./...
	cd sysadmin && $(GO) test -count=1 ./...

test-race:
	MAC_KEYVAULT_SKIP_KEYCHAIN=1 $(GO) test -race -count=1 ./...
	cd sysadmin && $(GO) test -race -count=1 ./...

build:
	$(GO) build ./...
	cd sysadmin && $(GO) build ./...
