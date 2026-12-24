# Building an agent

## Managed objects

Everything an agent serves is a `ManagedObject`:

```go
type ManagedObject interface {
	Scope() snmp.OID
	Get(ctx context.Context, oid snmp.OID) (snmp.Varbind, error)
	Next(ctx context.Context, oid snmp.OID) (snmp.Varbind, error)
	PrepareSet(ctx context.Context, vb snmp.Varbind) (snmp.SetTransaction, error)
}
```

You rarely implement it directly. The library provides scalars,
tables and a function adapter (`VirtualObject`); the interface is
there for virtual subtrees and data backed by your own store.

Register objects with `agent.Register(...)` for the default
context, or `agent.RegisterContext("tenant1", ...)` for a named
SNMPv3 context (see [Contexts](#contexts)). When scopes overlap,
the object with the longest (most specific) scope is consulted
first.

## Scalars

Typed constructors exist for the common SMI types. A scalar's
instance OID is its object OID plus `.0`.

| Constructor | Go type | Access argument |
|---|---|---|
| `Int32Scalar` | `*Scalar[int32]` | yes |
| `StringScalar` | `*Scalar[string]` | yes |
| `OctetStringScalar` | `*Scalar[[]byte]` | yes |
| `Gauge32Scalar` | `*Scalar[uint32]` | yes |
| `OIDScalar` | `*Scalar[OID]` | yes |
| `Counter32Scalar` | `*Scalar[uint32]` | no — always read-only |
| `Counter64Scalar` | `*Scalar[uint64]` | no — always read-only |
| `TimeTicksScalar` | `*Scalar[uint32]` | no — always read-only |

Counters and TimeTicks have no access parameter because SMI makes
them read-only.

```go
packets := snmp.Counter64Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.3"), 0)
packets.SetValue(packets.Value() + 1) // from application code
agent.Register(packets)
```

Options:

- `WithValidation(fn)` — reject SET values (`wrongValue`, or the
  status of an `*MOError` you return)
- `WithGetter(fn)` — produce the value on each read instead of
  storing it (live counters, database lookups)
- `WithSetter(fn)` — route committed SETs to application code;
  undo calls it again with the previous value

Access levels mirror SMI MAX-ACCESS: `NotAccessible`,
`AccessibleForNotify`, `ReadOnly`, `ReadWrite`, `ReadCreate`.

## Tables

```go
interfaces := snmp.NewTable(snmp.MustOID("1.3.6.1.4.1.99999.2"), []snmp.Column{
	{ID: 2, Access: snmp.ReadCreate, Kind: snmp.KindOctetString}, // descr
	{ID: 3, Access: snmp.ReadOnly, Kind: snmp.KindGauge32},       // speed
	{ID: 5, Access: snmp.ReadCreate, Kind: snmp.KindInteger32, IsRowStatus: true},
})
interfaces.AddRow(snmp.OID{1}, map[uint32]snmp.Value{
	2: snmp.StringValue("eth0"),
	3: snmp.Gauge32Value(1000),
	5: snmp.Integer32Value(snmp.RowStatusActive),
})
agent.Register(interfaces)
```

The entry OID defaults to table OID + `.1`. Instances are
addressed `entry.column.index` and walked in lexicographic
(column-major) order. Missing columns in `AddRow` take zero values
for their `Kind`; `Column.Validate` can reject SET values per
column.

### Index encoding

`AddRow`'s first argument is the raw index suffix as OID arcs —
you encode it following RFC 2578 §7.7:

- single integer index `n` → `snmp.OID{n}`
- composite indexes → arcs concatenated in INDEX order, e.g.
  `snmp.OID{1, 7}` for indexes (1, 7)
- fixed-size string index → one arc per byte
- variable-length string index → length arc followed by one arc
  per byte (unless the MIB declares `IMPLIED`, in which case no
  length arc)
- IpAddress index → four arcs, one per octet

The table does not know your INDEX definition; it stores and
orders whatever suffix you give it. Getting the encoding wrong
produces instance OIDs that managers addressing the table by the
MIB will not find, so encode exactly as the MIB specifies.

### RowStatus

With a RowStatus column (`IsRowStatus: true`), managers can create
and destroy rows over SNMP: `createAndGo` (4), `createAndWait`
(5), `active` (1), `notInService` (2), `destroy` (6) — including
setting other columns of the new row in the same SET, in any
varbind order. Columns that must be set during creation need
`ReadCreate` access; a `ReadOnly` column correctly returns
`notWritable` during creation. If the SET as a whole fails, a
tentatively created row is removed.

## Atomic SET

SETs are two-phase: every varbind is prepared (validated) first,
then all are committed; if a commit fails, earlier commits are
undone, and cleanup always runs. SETs are serialised per agent, so
your `PrepareSet`/`Commit` code never runs concurrently with
another SET on the same agent.

If you implement `ManagedObject` yourself, `PrepareSet` returns a
`SetTransaction` with `Commit`/`Undo`/`Cleanup`. Return
`*snmp.MOError` from `PrepareSet` to control the exact SNMP error
status (for example `ErrWrongValue`, `ErrNotWritable`,
`ErrNoCreation`); a plain error becomes `genErr`. From `Get`/`Next`,
return `ErrNoSuchObject`, `ErrNoSuchInstance` or `ErrEndOfMibView`
to signal the corresponding exception values.

## Virtual and external data

Your application's data does not have to live in the agent's
memory. A `VirtualObject` adapts functions to the interface, so a
subtree can be backed by a database, an API or a cache. This
complete example serves one computed instance:

```go
base := snmp.MustOID("1.3.6.1.4.1.99999.9")
instance := base.Append(1, 0)
agent.Register(&snmp.VirtualObject{
	Base: base,
	GetFunc: func(ctx context.Context, oid snmp.OID) (snmp.Varbind, error) {
		if !oid.Equal(instance) {
			return snmp.Varbind{}, snmp.ErrNoSuchInstance
		}
		return snmp.Varbind{OID: instance, Value: snmp.Integer32Value(7)}, nil
	},
	NextFunc: func(ctx context.Context, oid snmp.OID) (snmp.Varbind, error) {
		if oid.Compare(instance) >= 0 {
			return snmp.Varbind{}, snmp.ErrEndOfMibView
		}
		return snmp.Varbind{OID: instance, Value: snmp.Integer32Value(7)}, nil
	},
	// No PrepareFunc: SETs return notWritable.
})
```

For a computed table, `NextFunc` returns the next instance after
the given OID in lexicographic order; GETBULK and walks are built
on repeated `Next` calls, so `Next` must be correct and must
always advance.

## Contexts

Named contexts give one agent several independent MIB views,
selected by the SNMPv3 `contextName` (RFC 3411). Objects registered
in a context are invisible from the default context and vice
versa:

```go
tenantTemp := snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.1"), snmp.ReadOnly, 99)
agent.RegisterContext("tenant1", tenantTemp)
```

A manager selects it with `Target.ContextName: "tenant1"`.
Requests for an unregistered context are rejected with a Report
(`snmpUnknownContexts`). Access control still applies per security
name within each context; see [SNMPv3 and security](security.md).

## Serving and shutdown

```go
ctx, cancel := context.WithCancel(context.Background())
defer cancel()
err := agent.ListenAndServe(ctx, "udp", ":161") // or "tcp", "udp6", ...
if err != nil {
	log.Fatal(err)
}
```

Cancelling the context closes the socket and `ListenAndServe`
returns `nil`. `ServePacketConn(ctx, pc)` and
`ServeListener(ctx, ln)` serve on sockets you create yourself
(useful for tests and for binding specific interfaces), with the
same cancellation behaviour. There is no drain of in-flight
requests on shutdown: handlers already running may still try to
write their response to the closed socket and fail.

Relevant `AgentConfig` fields: `EngineID` and `EngineBoots` (see
[Deployment and hardening](deployment.md)), `Communities`,
`Users`, `UserPolicies`, `System`, `MaxMessageSize`,
`NotifyTargets`, `DisableFrameworkMIBs`, `Logger` (called once
per dropped or failed request).

## Concurrency contract

- Each incoming packet is handled in its own goroutine, so
  `ManagedObject.Get`/`Next` and scalar getters/setters **are
  called concurrently** and must be safe for concurrent use.
  SET transactions are the exception: they are serialised.
- `Scalar.Value`/`SetValue`, `Table.AddRow`/`DeleteRow`/`RowCount`
  are safe to call from application goroutines while serving.
- Register all objects (including contexts) before serving.
  Registration after serving starts is not part of the contract.
- A slow `Get`/`Next`/getter blocks only its own request, but it
  holds a goroutine; keep them fast or cache.

## Framework MIBs

Unless disabled, the agent registers the standard framework MIBs
over its live state — system group and `sysORTable`, engine
scalars, USM users, VACM, TARGET/NOTIFICATION, COMMUNITY and the
statistics groups. See [Framework MIBs](framework-mibs.md), and
scope their views deliberately: see
[Deployment and hardening](deployment.md).
