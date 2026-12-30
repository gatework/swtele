#!/bin/sh
# Run from the swtele root. The release check always uses GOWORK=off.
set -eu
go=${GO:-go}
root=$(pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/swtele-integration.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)
trap 'exit 1' HUP INT TERM

# Keep installed toolchains and build caches, but never read personal CLI settings.
GOPATH=$("$go" env GOPATH)
GOMODCACHE=$("$go" env GOMODCACHE)
GOCACHE=$("$go" env GOCACHE)
export GOPATH GOMODCACHE GOCACHE
export HOME="$work" TMPDIR="$work" GOWORK="$work/go.work"
unset SWTELE_VERSION_INDEX
if [ "${1:-}" != corpus-integration ]; then
    unset SWTELE_CORPUS SWTELE_VENDOR
fi

# archcheck identifies the project with "go list -m", which must return a
# single path. Bind the siblings only inside this disposable workspace.
"$go" work init "$root"
modules="netops net-connector netparse expect fabric wireless"
case "${SWTELE_INTEGRATION:-all}" in
    all) ;;
    netops) modules=netops ;;
    *) echo "SWTELE_INTEGRATION must be all or netops" >&2; exit 1 ;;
esac
for module in $modules; do
    path="github.com/gatework/$module"
    if [ "$module" = netops ]; then path="$path/v2"; fi
    "$go" work edit "-replace=$path=$root/../$module"
done
export GOFLAGS="-mod=readonly"
"$go" version
"$go" list -m -f '{{.Path}} {{.Version}} {{.Dir}}' github.com/gatework/swtele \
    github.com/gatework/netops/v2 github.com/gatework/net-connector github.com/gatework/fabric \
    github.com/gatework/wireless github.com/gatework/expect github.com/gatework/netparse
case "${1:-check-integration}" in
    check-integration)
        # tidy is intentionally reserved for the standalone release check.
        set -- standard fmt vet lint arch test vuln modverify ;;
    build-integration) set -- build ;;
    fuzz-integration) set -- fuzz ;;
    corpus-integration) set -- corpus ;;
    soak-integration)
        export SWTELE_SOAK_BATCHES=${SWTELE_SOAK_BATCHES:-12}
        "$go" test -race -count=1 -timeout=30m -v -run '^TestPublicationRecoverySoak$' ./internal/bootstrap
        exit 0 ;;
    *) echo "unknown integration target" >&2; exit 2 ;;
esac
"${MAKE:-make}" --no-print-directory GOWORK="$GOWORK" GOFLAGS="$GOFLAGS" "$@"
