# Framework MIBs

Unless `AgentConfig.DisableFrameworkMIBs` is set, every agent
serves the standard framework MIBs as managed objects over its
live state. They are not snapshots: counters move, tables reflect
current users/views/targets, and SETs change real behaviour —
subject to the writer's view, like any other object. Scope those
views deliberately; see [SNMPv3 and security](security.md).

| Module | OID root | Contents | Writable |
|---|---|---|---|
| SNMPv2-MIB (system group) | `1.3.6.1.2.1.1` | `sysDescr`, `sysObjectID`, `sysUpTime`, `sysContact`, `sysName`, `sysLocation`, `sysServices`, `sysORLastChange`, `sysORTable` | `sysContact`, `sysName`, `sysLocation` |
| SNMPv2-MIB (snmp group) | `1.3.6.1.2.1.11` | packet/request/error counters | `snmpEnableAuthenTraps` |
| SNMP-FRAMEWORK-MIB | `1.3.6.1.6.3.10` | `snmpEngineID/Boots/Time/MaxMessageSize` under `.2.1` | no |
| SNMP-MPD-MIB | `1.3.6.1.6.3.11` | unknown security models, invalid messages, unknown PDU handlers (`.2.1.1`–`.2.1.3`) | no |
| SNMP-USER-BASED-SM-MIB | `1.3.6.1.6.3.15` | `usmStats*` counters (`.1.1`), `usmUserSpinLock` (`.1.2.1`), `usmUserTable` (`.1.2.2`) | spin lock; user table (clone, destroy, protocol/public/storage changes) |
| SNMP-VIEW-BASED-ACM-MIB | `1.3.6.1.6.3.16` | context (`.1.1`), security-to-group (`.1.2`), access (`.1.4`), view spin lock (`.1.5.1`), view-tree-family (`.1.5.2`) tables | yes — this store is the access-control engine |
| SNMP-TARGET-MIB | `1.3.6.1.6.3.12` | target address (`.1.2`) and params (`.1.3`) tables, context counters (`.1.4`, `.1.5`) | address/params tables |
| SNMP-NOTIFICATION-MIB | `1.3.6.1.6.3.13` | notify (`.1.1`), filter profile (`.1.2`), filter (`.1.3`) tables | yes |
| SNMP-COMMUNITY-MIB | `1.3.6.1.6.3.18` | community table (`.1.1`), `snmpTrapAddress` (`.1.3`), `snmpTrapCommunity` (`.1.4`) | community table (trap scalars are read-only) |

Walk any of them with standard tools, for example:

```sh
snmpwalk -v2c -c public 127.0.0.1:1161 1.3.6.1.6.3.15
```

Advertise your own modules in `sysORTable` with
`agent.RegisterCapability(oid, description)`:

```go
agent.RegisterCapability(snmp.MustOID("1.3.6.1.4.1.99999"), "EXAMPLE-MIB")
```

## Known gaps

- USM **KeyChange** columns return `inconsistentValue`; cloned
  users' keys cannot yet be rotated over SNMP.
- Remotely created rows are **volatile** — nothing persists across
  restarts, including `engineBoots`. Persisting agent state is
  the application's responsibility today; see
  [Deployment and hardening](deployment.md) and
  [Known limitations](../reference/limitations.md).
- `snmpTargetAddrExtTable` (mask/max-message-size) is not
  implemented.
- Remote engine ID rows in `usmUserTable` are rejected; only this
  engine's users are modelled.
