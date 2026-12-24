# Contributing

Thanks for your interest in snmp4go.

## Development

Requires **Go 1.27 or later** (see `go.mod`). The library has no
third-party dependencies; please keep it that way — test-only
dependencies belong in `e2e/interop`'s separate module.

```sh
go test ./...          # unit + end-to-end tests
go vet ./...
./e2e/run.sh           # race detector + gosnmp interop
./e2e/external/run.sh  # net-snmp + SNMP4J interop (needs those tools + a JDK)
go test -run '^$' -bench . -benchmem
```

## Guidelines

- Protocol behaviour should cite the RFC section it implements,
  in code comments where it is not obvious.
- New features need tests at the level they operate: unit for
  codec/USM, end-to-end (real manager against real agent) for
  protocol behaviour, external interop where wire compatibility
  with other implementations matters.
- Agents parse untrusted input: keep BER decoding strict and add
  fuzz corpus entries for decoder changes
  (`go test -fuzz FuzzDecodeMessage`).
- Documentation lives in `docs/` (MkDocs Material). Preview with
  `pip install mkdocs-material && mkdocs serve`; CI builds with
  `--strict`, so broken links fail. Every claim in the docs must
  be backed by code or tests, and Go snippets must compile.
- Performance-sensitive changes should include before/after
  benchmark numbers (see `docs/PERFORMANCE.md`).
- User-visible changes get a `CHANGELOG.md` entry.

## Reporting issues

Include the SNMP version, security level and protocols involved,
the operation, and — if you can — a packet capture or the peer
implementation (net-snmp/SNMP4J/gosnmp version) that shows the
problem. Interoperability bugs are especially welcome.

For security issues, please report privately to the maintainer
rather than opening a public issue, and allow time for a fix
before disclosure.
