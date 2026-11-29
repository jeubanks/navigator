#!/bin/sh
# Checks that this machine builds and lints with what CI uses: the Go
# toolchain named in go.mod and the golangci-lint pinned in
# .github/workflows/ci.yml. make ci runs it first, so the local gate and
# GitHub CI never drift apart unnoticed. Usage: scripts/versions.sh [golangci-lint]
set -u

lint=${1:-golangci-lint}
want_go=$(sed -n 's/^toolchain //p' go.mod)
want_lint=$(sed -n 's/^ *version: v\([0-9.]*\).*/\1/p' .github/workflows/ci.yml | head -n 1)
install="go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$want_lint"

if [ -z "$want_go" ] || [ -z "$want_lint" ]; then
	echo "versions: no toolchain line in go.mod or no golangci-lint version in .github/workflows/ci.yml" >&2
	exit 1
fi

have_go=$(GOTOOLCHAIN=local go env GOVERSION)
if [ "$have_go" != "$want_go" ]; then
	echo "versions: Go here is $have_go, CI uses $want_go (toolchain in go.mod)." >&2
	echo "  To move CI to this Go, set 'toolchain $have_go' in go.mod." >&2
	exit 1
fi

if ! out=$("$lint" version 2>/dev/null); then
	echo "versions: golangci-lint not found ($lint). Install it with:" >&2
	echo "  $install" >&2
	exit 1
fi
have_lint=$(echo "$out" | sed -n 's/.*has version v*\([0-9.]*\).*/\1/p')
built=$(echo "$out" | sed -n 's/.*built with \(go[0-9.]*\).*/\1/p')
if [ "$have_lint" != "$want_lint" ]; then
	echo "versions: golangci-lint here is v$have_lint, CI pins v$want_lint (.github/workflows/ci.yml)." >&2
	echo "  To move CI to this one, set 'version: v$have_lint' there; or install CI's with:" >&2
	echo "  $install" >&2
	exit 1
fi
# A golangci-lint built with an older Go cannot read this Go's packages.
if [ "${built%.*}" != "${want_go%.*}" ]; then
	echo "versions: golangci-lint was built with $built but Go is $want_go; rebuild it with:" >&2
	echo "  $install" >&2
	exit 1
fi
echo "versions: $want_go and golangci-lint v$have_lint, as CI"
