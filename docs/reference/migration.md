# Migration

Concept mappings for users coming from gosnmp (manager) or
SNMP4J / SNMP4J-Agent. These are orientation aids, not
signature-for-signature equivalents; check the
[API reference](https://pkg.go.dev/github.com/wasim-nihal/snmp4go) for
exact types.

## From gosnmp

gosnmp is manager-only; snmp4go covers manager and agent with one
API. The main differences: configuration is a `Target` value
instead of fields on a client struct, every call takes a
`context.Context`, OIDs are a typed `snmp.OID` rather than strings,
and values are a tagged union (`snmp.Value`) rather than
`interface{}`.

| gosnmp | snmp4go |
|---|---|
| `gosnmp.GoSNMP{Target, Port, Community, Version, Timeout, Retries}` + `Connect()` | `snmp.Dial(ctx, snmp.Target{Address, Community, Version, Timeout, Retries})` |
| `Version1` / `Version2c` / `Version3` | `snmp.Version1` / `Version2c` / `Version3` |
| `UsmSecurityParameters{UserName, AuthenticationProtocol, AuthenticationPassphrase, PrivacyProtocol, PrivacyPassphrase}` | `snmp.User{Name, AuthProtocol, AuthPassphrase, PrivProtocol, PrivPassphrase}` |
| `Get([]string{oid})` → `*SnmpPacket` | `client.Get(ctx, oid)` → `[]snmp.Varbind` |
| `GetNext`, `GetBulk(nonRepeaters, maxRepetitions, oids)` | `client.GetNext`, `client.GetBulk(ctx, nonRepeaters, maxRepetitions, oids...)` |
| `Set([]SnmpPDU{{Name, Type, Value}})` | `client.Set(ctx, snmp.Varbind{OID, Value})` with typed value constructors |
| `Walk(rootOid, walkFn)` / `BulkWalk` | `client.Walk(ctx, root, fn)` / `client.BulkWalk(ctx, root, maxRepetitions, fn)`; `WalkAll`/`BulkWalkAll` collect |
| `SendTrap(trap)` | `client.SendTrap(ctx, uptimeTicks, trapOID, varbinds...)`; `SendInform` for confirmed |
| `SnmpPDU{Name, Type, Value interface{}}` | `snmp.Varbind{OID, Value}`; check `Value.Kind`, then `Int`/`Uint`/`Bytes`/`OID`/`IP` |
| error-status on the packet | `*snmp.PDUError{Status, Index}` returned as the error |
| `Close()` on the connection | `client.Close()` |

Notes:

- Timeout is per attempt and `Retries` counts additional attempts
  (default 1) — see [Building a manager](../guide/manager.md#timeouts-and-retries).
- There is no global default client; dial one `Client` per target.
- For name→OID resolution, load MIB files with the
  [`mib` package](../guide/mib-parsing.md) instead of hard-coding
  numeric OIDs.

## From SNMP4J / SNMP4J-Agent

| SNMP4J concept | snmp4go |
|---|---|
| `Snmp` session + `CommunityTarget`/`UserTarget` | `snmp.Client` from `snmp.Dial(ctx, snmp.Target{...})` |
| `PDU` / `ScopedPDU`, `VariableBinding`, `Variable` types | `snmp.PDU`, `snmp.Varbind`, `snmp.Value` (tagged union) |
| `USM`, `UsmUser`, security levels | `snmp.User`; level derived from auth/priv protocols |
| `VACM`, views, groups, access entries | live VACM store; programmatic `View`/`ViewPolicy`, or configure over SNMP |
| `MOScalar`, `MOTable`, `ManagedObject` | `snmp.Scalar[T]`, `snmp.Table`, `snmp.ManagedObject` interface |
| SET phases prepare/commit/undo/cleanup | `PrepareSet` returning `snmp.SetTransaction` (`Commit`/`Undo`/`Cleanup`) |
| `AgentConfigManager`, `MOServer`, contexts | `snmp.Agent`, `Register` / `RegisterContext` |
| AgenPro-generated agent code | `mib2go`-generated structs (see [code generation](../guide/mib-codegen.md) for what is and is not generated) |
| `TransportMapping` (UDP/TCP) | `ListenAndServe(ctx, "udp"\|"tcp", addr)`, or your own socket via `ServePacketConn`/`ServeListener` |
| Notification originator / `Target` MIB config | `agent.Notify`, `agent.NotifyConfigured`, `ConfiguredTarget` |

Differences to be aware of: there is no message-dispatcher
plumbing to configure, no AgentX or proxy support, no TLS/DTLS
transport security, and USM KeyChange is not implemented — see
[Known limitations](limitations.md).
