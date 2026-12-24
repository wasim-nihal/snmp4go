# Building a manager

## Targets and clients

A `Client` is a session with one target. It is safe for concurrent
use, but requests on one connection are serialised. For parallel
polling, dial one client per worker or per target (see
[Polling many targets](#polling-many-targets)).

```go
client, err := snmp.Dial(ctx, snmp.Target{
	Network:   "udp", // default; or "tcp", "udp6", "tcp6", ...
	Address:   "192.0.2.10:161",
	Version:   snmp.Version2c,
	Community: "public",
	Timeout:   2 * time.Second, // per attempt; this is the default
	Retries:   1,               // additional attempts; this is the default
})
if err != nil {
	log.Fatal(err)
}
defer client.Close()
```

For SNMPv3, set `Version: snmp.Version3` and a `User`; engine
discovery happens during `Dial` (so an unreachable or
misconfigured v3 agent fails at `Dial`, not at first `Get`), and
Report PDUs for unknown engine ID or not-in-time-window trigger
resynchronisation and one retry automatically. `ContextName`
selects a named context on the agent.

## Timeouts and retries

- `Timeout` is **per attempt**, not per operation. A `Get` with
  `Timeout: 2s, Retries: 1` can take up to ~4 s before failing.
- `Retries` counts **additional** attempts after the first. The
  default is 1 (two attempts total).
- Retries resend the identical request. For SET this is normally
  harmless (setting the same value again), but if the first
  attempt was applied and only the response was lost, a
  non-idempotent SET is applied twice — keep SETs idempotent.
- On TCP, a timeout usually means a dead or stuck connection;
  close the client and redial rather than retrying on it.
- Cancelling the context aborts the wait between attempts and is
  checked while waiting for a response; the returned error wraps
  `ctx.Err()`.

## Operations

```go
vbs, err := client.Get(ctx, snmp.OIDSysDescr.Append(0), snmp.OIDSysName.Append(0))
vbs, err = client.GetNext(ctx, snmp.OIDSystem)
vbs, err = client.GetBulk(ctx, 0, 50, snmp.OIDSystem) // non-repeaters, max-repetitions
vbs, err = client.Set(ctx, snmp.Varbind{
	OID:   snmp.MustOID("1.3.6.1.4.1.99999.1.2.0"),
	Value: snmp.Integer32Value(2),
})
_ = vbs
_ = err
```

## Errors

Manager calls fail in distinct ways; handle them distinctly.

| Situation | What you get |
|---|---|
| No response after all attempts (agent down, wrong community, firewall) | a network timeout error (`net.Error` with `Timeout() == true`) |
| Agent replied with an error-status (e.g. `notWritable`, `wrongValue`, `tooBig`) | `*snmp.PDUError` with `Status` and 1-based varbind `Index` |
| Object/instance does not exist, or walk reached the end | **not an error** — the varbind's `Value.Kind` is `KindNoSuchObject`, `KindNoSuchInstance` or `KindEndOfMibView` |
| SNMPv3 security failure reported by the agent (unknown user, wrong digest, …) | an error naming the Report counter varbind |
| Response fails USM verification/decryption locally | `*snmp.SecurityError` |
| Context cancelled/deadline | wraps `ctx.Err()` |

```go
vbs, err := client.Get(ctx, snmp.MustOID("1.3.6.1.4.1.99999.1.1.0"))
if err != nil {
	var pduErr *snmp.PDUError
	var secErr *snmp.SecurityError
	switch {
	case errors.As(err, &pduErr):
		log.Printf("agent error %s at varbind %d", pduErr.Status, pduErr.Index)
	case errors.As(err, &secErr):
		log.Printf("security failure: %v", secErr)
	default:
		log.Printf("request failed (timeout?): %v", err)
	}
} else if vbs[0].Value.Kind == snmp.KindNoSuchInstance {
	log.Print("no such instance")
}
```

Notes:

- An unknown or wrong **community** is silently dropped by agents
  (by design, RFC 3584), so it looks exactly like a timeout. The
  same applies to many v3 failures at `noAuthNoPriv`.
- In SNMPv1 there are no exception values: a missing object makes
  the whole request fail with `*PDUError` status `noSuchName`.
- `tooBig` means the response did not fit; request fewer varbinds
  or use `GetBulk` with smaller `maxRepetitions`. Walks handle
  this by trimming repetitions.
- Timeout and `tooBig` are retryable (with smaller requests for
  `tooBig`); `wrongValue`/`notWritable`/`noCreation` are not —
  fix the request.

## Walks

```go
all, err := client.BulkWalkAll(ctx, snmp.OIDSystem) // GETBULK, recommended
all, err = client.WalkAll(ctx, snmp.OIDSystem)      // GETNEXT
err = client.BulkWalk(ctx, snmp.OIDSystem, 50, func(vb snmp.Varbind) error {
	// streaming form for large subtrees; return an error to stop
	fmt.Println(vb.OID, vb.Value)
	return nil
})
_ = all
_ = err
```

Walks verify strict OID ordering and stop at the subtree boundary,
so a misbehaving agent cannot loop your poller forever. For
SNMPv1 targets use `Walk`/`WalkAll`; v1 has no GETBULK.

## Values and OIDs

`snmp.Value` is a tagged union: `Kind`, `Int` (Integer32), `Uint`
(Counter32/64, Gauge32, TimeTicks), `Bytes` (OctetString, Opaque),
`OID`, `IP`. Constructors: `Integer32Value`, `StringValue`,
`OctetStringValue`, `Counter32Value`, `Counter64Value`,
`Gauge32Value`, `TimeTicksValue`, `OIDValue`, `IPAddressValue`,
`OpaqueValue`, `NullValue`. Always check `Kind` before reading a
field — an exception value has no meaningful `Int`/`Bytes`.

OIDs: `snmp.ParseOID("1.3.6.1.2.1.1.1.0")`, `snmp.MustOID(...)`
for constants, `oid.Append(...)`, `oid.Compare(other)`,
`oid.HasPrefix(prefix)`. If you have MIB files, the
[`mib` package](mib-parsing.md) resolves names to OIDs and back.

## Polling many targets

One `Client` per target, a bounded worker pool across targets, and
a per-target context deadline. Clients are cheap; the expensive
part is waiting on slow agents, so bound concurrency and give each
target its own timeout budget:

```go
targets := []snmp.Target{
	{Address: "192.0.2.10:161", Version: snmp.Version2c, Community: "public"},
	{Address: "192.0.2.11:161", Version: snmp.Version2c, Community: "public"},
}
sem := make(chan struct{}, 16) // at most 16 targets at once
var wg sync.WaitGroup
for _, target := range targets {
	wg.Add(1)
	go func(target snmp.Target) {
		defer wg.Done()
		sem <- struct{}{}
		defer func() { <-sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		client, err := snmp.Dial(ctx, target)
		if err != nil {
			log.Printf("%s: %v", target.Address, err)
			return
		}
		defer client.Close()
		vbs, err := client.Get(ctx, snmp.OIDSysUpTime.Append(0))
		if err != nil {
			log.Printf("%s: %v", target.Address, err)
			return
		}
		fmt.Println(target.Address, "uptime ticks", vbs[0].Value.Uint)
	}(target)
}
wg.Wait()
```

For SNMPv3 targets, `Dial` includes engine discovery; keep
clients open across poll cycles instead of redialling, and redial
only after errors.

## Traps and informs

Sending and receiving notifications is covered in
[Notifications](notifications.md).
