#!/bin/sh
# Builds the private link for every system HomeGuard supports. Needs Go. The versions and their checksums are fixed in go.mod and go.sum.
set -e
cd "$(dirname "$0")"
b() { mkdir -p "bin/$3"; CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w" -o "bin/$3/homeguard-link$4" .; }
b windows amd64 win32-x64 .exe
b darwin arm64 darwin-arm64
b darwin amd64 darwin-x64
b linux amd64 linux-x64
