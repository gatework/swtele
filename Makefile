# Shared gates come from the published go-standards; see standard.mk.
CATALOG_WORKSPACE := $(or $(GOWORK),auto)
include standard.mk

CHECK_EXTRA := modverify

# Resolve the generator against the selected module or workspace and compare
# in a disposable directory. The standalone build uses the checked-in files.
.PHONY: check-generated
check-generated:
	@GO="$(GO)" GOWORK="$(CATALOG_WORKSPACE)" sh qa/generate-vendors.sh --check

.PHONY: modverify build corpus fuzz
modverify:
	$(GO) mod verify

build:
	$(GO) build -o bin/swtele ./cmd/swtele

# Exercise unpublished sibling APIs without changing the release gate or go.mod.
.PHONY: check-integration build-integration soak-integration fuzz-integration corpus-integration
check-integration build-integration soak-integration fuzz-integration corpus-integration:
	@GO="$(GO)" MAKE="$(MAKE)" sh qa/check-integration.sh "$@"

# Private corpus: real device snapshots kept outside the repository (TST-3).
export SWTELE_CORPUS SWTELE_VENDOR
corpus:
	@test -n "$$SWTELE_CORPUS" || { echo "SWTELE_CORPUS is required" >&2; exit 1; }
	@$(GO) test -count=1 -run '^TestPrivateCorpus$$' -v ./internal/corpus

FUZZTIME ?= 30s
fuzz:
	$(GO) test -run '^$$' -fuzz '^FuzzQueryUnits$$' -fuzztime $(FUZZTIME) ./internal/cli
	$(GO) test -run '^$$' -fuzz '^FuzzDecodeVendors$$' -fuzztime $(FUZZTIME) ./vendors
	$(GO) test -run '^$$' -fuzz FuzzDecode -fuzztime $(FUZZTIME) ./vendors/comware
