# Known limitations

The honest list, in one place. If one of these blocks you, it is
better to know before adopting than after.

## Agent

- **No persistence.** EngineBoots, remotely created users, views,
  communities and notification targets live in memory and are lost
  on restart. Persisting engineBoots and replaying configuration
  is the application's responsibility (see
  [Deployment and hardening](../guide/deployment.md)).
- **USM KeyChange is not implemented.** The key-change columns of
  `usmUserTable` return `inconsistentValue`; a cloned user's keys
  cannot be rotated over SNMP. Diffie-Hellman key change
  (RFC 2786) is likewise absent.
- **No AgentX** (RFC 2741) subagent or master, and **no proxy
  forwarder** (RFC 3413). One process serves one agent identity;
  aggregation patterns are limited to per-instance agents or
  leader election.
- **No transport security model**: no TLS/DTLS (RFC 6353), no SSH
  (RFC 5592). USM authPriv is the security mechanism.
- `snmpTargetAddrExtTable` is not implemented; remote engine ID
  rows in `usmUserTable` are rejected.
- No request rate limiting, and shutdown does not drain in-flight
  requests.
- Registration of managed objects after serving has started is
  not part of the contract; register before serving.

## Manager

- One connection per client, requests serialised per connection.
  Parallel polling means multiple clients (see
  [Building a manager](../guide/manager.md#polling-many-targets)).
- Inform retransmission uses the target's timeout/retry policy;
  there is no separate inform schedule, and duplicates are
  possible.
- Notification receiving does not filter by community or source;
  undecodable notifications are dropped silently.

## MIB parser and code generator

- Constraints (`SIZE`, ranges) are skipped, not enforced; enum
  membership is not validated on SET.
- `DEFVAL` is not applied; generated objects start at zero values.
- `AUGMENTS` generates a plain independent table, without
  shared-index or cascade-delete semantics.
- No typed index helpers; index suffixes are encoded by hand.
- `BITS` maps to a string scalar; unknown or unresolved syntaxes
  also degrade to string instead of failing generation.
- Notifications/traps generate OID constants only; groups and
  compliance statements generate nothing.
- Resolution is by symbol name across loaded modules; same-named
  symbols in different modules collide (later load wins), and
  generated-name collisions are not detected.
- `mib2go` warns about unresolved OIDs but exits 0; check stderr
  in CI.
- SMIv1 `write-only` access becomes read-only (no write-only in
  the runtime).

## Project

- Pre-v1: APIs may change. Requires Go 1.27 or later. See
  [Versioning and stability](stability.md).
