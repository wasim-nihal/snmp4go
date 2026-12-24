# Versioning and stability

## Status

snmp4go is pre-v1 (v0). The core protocol, manager, agent,
framework MIBs and MIB tooling are implemented and tested, but
the public API may still change before v1. Pin an exact version
(or a commit) if you depend on it, and read the changelog when
upgrading.

## Supported Go versions

**Go 1.27 or later** is required; that is the `go` directive in
the module's `go.mod`, and older toolchains will refuse to build
it. The library uses only the standard library and has no
third-party dependencies, so it builds wherever Go does. CI
currently runs on Linux; other platforms are expected to work via
the standard `net` package but are not part of the tested matrix.

## What stability will mean at v1

- Semantic versioning: breaking API changes only in major
  releases; new features in minor releases; fixes in patch
  releases.
- The Go version floor will be stated per release and raised only
  in minor or major releases, never in a patch release.
- Deprecated APIs will be marked in godoc and kept for at least
  one minor release before removal in a major release.

Until v1, treat every release as potentially breaking and check
[Known limitations](limitations.md) for behaviour that is
intentionally incomplete.
