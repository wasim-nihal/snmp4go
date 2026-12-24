# Notifications

## Sending from an agent

Directly to one target:

```go
linkDown := snmp.MustOID("1.3.6.1.6.3.1.1.5.3")
ifIndex := snmp.MustOID("1.3.6.1.2.1.2.2.1.1.2")
err := agent.Notify(ctx, snmp.Target{
	Address: "192.0.2.20:162", Version: snmp.Version2c, Community: "public",
}, linkDown, false, // trap, not inform
	snmp.Varbind{OID: ifIndex, Value: snmp.Integer32Value(2)})
if err != nil {
	log.Printf("notify: %v", err)
}
```

`sysUpTime.0` and `snmpTrapOID.0` are prepended automatically for
v2c/v3. For v1 targets, well-known trap OIDs (coldStart,
warmStart, linkDown, linkUp, authenticationFailure) are mapped to
generic trap codes; other OIDs are sent as enterprise-specific.

Or through the TARGET/NOTIFICATION MIB configuration, which is
also visible and editable over SNMP:

```go
cfg := snmp.AgentConfig{
	NotifyTargets: []snmp.ConfiguredTarget{{
		Name: "noc", Network: "udp", Address: "192.0.2.20:162",
		Version: snmp.Version3, UserName: "alice", Inform: true,
	}},
	Users: []*snmp.User{{
		Name: "alice", AuthProtocol: snmp.AuthSHA256,
		AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}},
}
agent, err := snmp.NewAgent(cfg)
if err != nil {
	log.Fatal(err)
}
linkDown := snmp.MustOID("1.3.6.1.6.3.1.1.5.3")
if err := agent.NotifyConfigured(ctx, linkDown); err != nil {
	log.Printf("notify configured: %v", err)
}
```

`NotifyConfigured` iterates the notify table, matches target
address tags, looks up parameters, applies notify filter profiles
(longest subtree match wins, exclusion wins ties) and sends a trap
or inform per entry, returning joined errors. A v3 target's
`UserName` must match a configured user.

A manager can also send notifications directly with
`client.SendTrap(ctx, uptimeTicks, trapOID, varbinds...)` and
`client.SendInform(...)`.

## Traps vs informs

Traps are fire-and-forget: one datagram, no acknowledgement, no
retry. Informs wait for the receiver's Response. Retransmission
uses the same policy as requests: the inform is resent with the
target's per-attempt `Timeout` and `Retries` count (defaults 2 s
and 1 additional attempt), resending identical bytes, and
`SendInform` returns an error if no acknowledgement arrives.
There is no separate inform retry schedule, and a receiver may
therefore see duplicates — deduplicate on the receiving side if
that matters.

Use informs for events you cannot afford to lose, traps for
high-volume or best-effort signals.

## Receiving

```go
users := map[string]*snmp.User{
	"alice": {
		Name: "alice", AuthProtocol: snmp.AuthSHA256,
		AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	},
}
err := snmp.ListenNotifications(ctx, "udp", ":162", users,
	func(ctx context.Context, msg *snmp.Message, source net.Addr) {
		for _, vb := range msg.PDU.Varbinds {
			fmt.Println(source, vb.OID, vb.Value)
		}
	})
if err != nil {
	log.Fatal(err)
}
```

- `users` supplies USM users for decoding v3 notifications; pass
  `nil` for v1/v2c only. Notifications that fail decoding or
  authentication are dropped silently.
- The handler runs in its own goroutine per packet, so a slow
  handler does not block reception — but handlers run
  concurrently with each other, and for informs the
  acknowledgement is sent **after** the handler returns, so a slow
  handler delays the ack and may cause the sender to retransmit.
  Queue work and return quickly.
- Cancelling the context stops the listener and returns `nil`.
- There is no built-in filtering by community or source address;
  check `msg.Community` / `source` in the handler if you need it.
