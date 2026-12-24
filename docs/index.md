# snmp4go

A Go-native SNMP library for building **managers** and **agents**.
MIBs are implemented as **Go objects** — scalars, tables, or your
own types implementing one small interface — rather than lists of
OID callbacks. Textual MIB modules can be parsed and turned into
Go objects with the included `mib2go` code generator, and the same
parser provides name↔OID resolution for managers.

snmp4go is an independent implementation written from the SNMP
RFCs. It is not a port or clone of any other SNMP library; other
implementations appear in this documentation only as
interoperability and benchmarking counterparts.

!!! warning "Status"
    Pre-v1 (v0). The core protocol, manager, agent, framework MIBs
    and MIB tooling are implemented and tested, and interoperability
    harnesses for gosnmp, net-snmp and SNMP4J run in CI. APIs may
    still change before v1; see
    [Versioning and stability](reference/stability.md) and
    [Known limitations](reference/limitations.md) before depending
    on it in production.

Requires **Go 1.27 or later**. The library has no third-party
dependencies.

## Highlights

- **SNMPv1, SNMPv2c and SNMPv3** (USM) over **UDP and TCP**
- Manager: `Get`, `GetNext`, `GetBulk`, `Set`, `Walk`, `BulkWalk`,
  trap/inform sending and receiving, engine discovery and
  resynchronisation
- Agent: lexicographic GETNEXT/GETBULK, **atomic SET with two-phase
  commit**, RowStatus row creation, named contexts, view-based
  access control (VACM)
- **MIB parser and code generator** (SMIv1/SMIv2): generate typed
  Go scalars and tables from MIB files, or resolve names to OIDs
  at runtime
- Standard framework MIBs served over live agent state:
  SNMPv2-MIB, SNMP-FRAMEWORK-MIB, SNMP-MPD-MIB,
  SNMP-USER-BASED-SM-MIB, SNMP-VIEW-BASED-ACM-MIB, SNMP-TARGET-MIB,
  SNMP-NOTIFICATION-MIB, SNMP-COMMUNITY-MIB — users, views,
  communities and notification targets can be configured over SNMP
  itself
- USM authentication MD5, SHA-1, SHA-224/256/384/512; privacy DES,
  AES-128/192/256
- Strict BER decoding, because agents parse untrusted network input

## Where to start

- [Getting started](getting-started.md) — install, first agent,
  first manager
- [Building an agent](guide/agent.md) — managed objects, scalars,
  tables, custom objects, contexts
- [Building a manager](guide/manager.md) — polling, walks, errors,
  timeouts and retries
- [MIB parsing](guide/mib-parsing.md) and
  [Generating Go code from MIBs](guide/mib-codegen.md)
- [SNMPv3 and security](guide/security.md) — USM users, views, VACM
- [Deployment and hardening](guide/deployment.md)
- [Examples](reference/examples.md),
  [RFC coverage](reference/rfc-coverage.md),
  [Known limitations](reference/limitations.md) and the
  [API reference](https://pkg.go.dev/github.com/wasim-nihal/snmp4go)
