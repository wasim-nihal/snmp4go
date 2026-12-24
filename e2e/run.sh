#!/bin/sh
# Full test pass: unit + end-to-end (race detector) and the external
# gosnmp interop harness.
set -eu
cd "$(dirname "$0")/.."
go vet ./...
go test -race -count=1 ./...
cd e2e/interop
go run .
