#!/bin/sh
# Use the caller's Go workspace, never a hard-coded sibling checkout.
# Stage every table before changing any file in the source tree.
set -eu
cd "$(dirname "$0")/../vendors"
go=${GO:-go}
work=$(mktemp -d "${TMPDIR:-/tmp}/swtele-catalog.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

routes=routing_commands_generated.go
runtime=telemetry_commands_generated.go
guards=dependent_generated.go
if ! "$go" run genrouting.go -out "$work/$routes" -telemetry "$work/$runtime" ||
   ! "$go" run gendependent.go -out "$work/$guards"; then
    echo 'Generation requires net-connector with TelemetryReader, RoutingReader and DependentReader. Select an updated dependency or Go workspace. Catalogs unchanged.' >&2
    exit 1
fi

# A successful build with absent declarations must not wipe a catalog.
for file in "$routes" "$runtime" "$guards"; do
    for key in h3c_wireless h3c cisco_nxos cisco_ios radware palo_alto hillstone; do
        if [ "$file" = "$guards" ] && [ "$key" = palo_alto ]; then continue; fi
        if ! grep -Eq "^[[:space:]]*\"$key\": [{]$" "$work/$file"; then
            echo "Missing $key declarations in $file. Catalogs unchanged." >&2
            exit 1
        fi
    done
done
for file in "$routes" "$runtime" "$guards"; do
    if [ "${1:-}" = --check ]; then
        diff -u "$file" "$work/$file"
    elif ! cmp -s "$file" "$work/$file"; then
        cp "$work/$file" "$file"
    fi
done
