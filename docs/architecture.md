# Architecture

How snmp4go is put together, for users evaluating it and
contributors working on it. For what is implemented per RFC, see
[RFC coverage](reference/rfc-coverage.md); for gaps, see
[Known limitations](reference/limitations.md).

## Shape

snmp4go is implemented from scratch from the SNMP RFCs; it is
not a port of any existing library, and its API is designed for
Go rather than mirroring another language's class model.

One Go module, no third-party dependencies. The root package
`snmp4go` contains the protocol core, manager and agent; the
`mib` subpackage contains the MIB parser, resolver and code
generator; `cmd/mib2go` is its command-line front end.

```text
manager:  Client ── Target (version, community/user, timeout/retries)
agent:    Agent ── contexts ── Registry ── ManagedObjects
                     │
                     ├─ VACM store (access control)
                     ├─ USM users, communities
                     └─ framework MIB objects over live state
wire:     Message/PDU/Value/OID  ⇄  strict BER codec  ⇄  UDP / TCP
```

## Core types

- `OID` is a slice of arcs with parsing, comparison and prefix
  operations. `Value` is a tagged union over the SMI types plus
  the three exception values. `Varbind` pairs them.
- `Message` and `PDU` model the wire format for v1, v2c and v3,
  including Report PDUs and the v1 trap form. Encoding/decoding is
  strict BER: definite lengths only, non-minimal length encodings
  and trailing bytes rejected, because agents parse untrusted
  network input.
- USM (authentication, privacy, key localisation, discovery,
  timeliness) is implemented in the core and used by both manager
  and agent. Localised keys are cached per user/engine.

## Manager

A `Client` is one session with one `Target`. Requests are
serialised per connection; engine discovery happens at `Dial` for
v3, and unknown-engine-ID / not-in-time-window Reports trigger
resynchronisation and one retry. Walks are built on GETNEXT /
GETBULK with strict-ordering checks. Notification sending and
receiving (with inform acknowledgement) are part of the same
package.

## Agent

An `Agent` owns one engine identity, a set of named contexts
(each a `Registry` of managed objects), USM users, communities,
and the framework-MIB state. Each packet is handled in its own
goroutine; SET transactions are serialised and two-phase
(prepare all varbinds, then commit, undo on failure, always
clean up).

Managed objects implement one interface — `Scope`, `Get`, `Next`,
`PrepareSet`. Scalars (`Scalar[T]`), in-memory tables (`Table`,
with RowStatus) and function adapters (`VirtualObject`) cover the
common cases; anything that can answer those four methods for a
subtree can be registered, which is also where a future AgentX
subagent or proxy forwarder would plug in. Neither is implemented
today.

Access control is a live VACM store: programmatic view policies
are translated into security-to-group, access and view entries at
startup, and the framework MIB tables expose that same store, so
remote configuration takes effect immediately. A custom
`AccessControl` can replace it.

The framework MIBs (SNMPv2-MIB, FRAMEWORK, MPD, USM, VACM,
TARGET, NOTIFICATION, COMMUNITY) are ordinary managed objects
backed by the agent's live state — counters, user table, VACM
tables, target/notify tables — registered by default and
disableable as a whole. All of that state is in memory; nothing
is persisted by the library.

## MIB tooling

The `mib` package lexes and parses SMIv1/SMIv2 modules into a
`Module`/`Object` model, resolves OIDs across modules (with
built-in standard roots), and provides name↔OID resolution for
managers. The code generator renders a module as Go source:
OID variables, enumeration constants, a struct of typed scalars
and tables, and registration helpers. Generated code depends only
on the root package.

## Testing

- Unit tests for the codec, USM (including RFC 3414 test vectors),
  OID/value handling and the MIB parser/generator, plus a fuzz
  target for message decoding.
- End-to-end tests running the real manager against the real agent
  over TCP: version and USM auth/priv matrices, GET/GETNEXT/
  GETBULK/SET semantics, RowStatus lifecycle, views, contexts,
  framework-MIB remote configuration, error paths, concurrency,
  large and virtual tables, generated-code agents.
- Interoperability harnesses in `e2e/`: gosnmp as manager;
  net-snmp tools and an SNMP4J manager against the agent; the
  manager against net-snmp `snmpd`. These run in CI over TCP and
  UDP; see `.github/workflows/`.
