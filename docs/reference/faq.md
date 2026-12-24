# Troubleshooting / FAQ

## My request times out and I get no error from the agent

The most common causes, in order:

- **Wrong or unknown community** (v1/v2c): agents silently drop
  these by design, so it looks exactly like a dead agent. Check
  the community string and that the agent actually has that
  community configured — there are no defaults.
- **Wrong port or transport**: agents conventionally listen on
  UDP 161, notifications on UDP 162; the examples use 1161. A TCP
  client against a UDP-only agent (or vice versa) times out.
- **View excludes the OID**: for GET this returns `noSuchObject`
  rather than timing out, but a walk of an excluded subtree
  returns nothing. Check the user's/community's read view.
- **Firewall / UDP blocked** between manager and agent.

## SNMPv3: "unknown user" or wrong-digest errors

The agent returned a Report naming the counter
(`usmStatsUnknownUserNames`, `usmStatsWrongDigests`). The user
name, auth protocol or auth passphrase does not match the agent's
configuration. Remember the security level is derived from the
user's protocols on both sides — configuring auth on the manager
but not the agent (or different protocols) fails this way. See
[SNMPv3 and security](../guide/security.md).

## SNMPv3 worked, then broke after the agent restarted

If the agent's engineID changed (for example it was generated
randomly at startup), every manager's localised keys are invalid.
Set a stable `EngineID` and persist/increment `EngineBoots`; see
[Deployment and hardening](../guide/deployment.md). A plain
restart with the same engineID is handled automatically via
not-in-time-window resynchronisation.

## GET returns noSuchObject / noSuchInstance

- `noSuchObject`: nothing is registered at or below that OID in
  this context/view — wrong OID, wrong context name, or the
  subtree is outside your read view.
- `noSuchInstance`: the object exists but that instance does not —
  classically, forgetting the `.0` suffix on a scalar, or a table
  row index that does not exist (check your index encoding).

In SNMPv1 both become a `noSuchName` error for the whole request.

## SET fails with notWritable / wrongValue / noCreation

- `notWritable`: the object or column is read-only for you —
  check MAX-ACCESS and your write view. Table columns set during
  row creation need `ReadCreate`.
- `wrongValue`: a validation hook rejected the value (or an enum
  value outside the allowed set, if the application validates).
- `noCreation`: the instance does not exist and cannot be created
  that way — wrong OID suffix, or creating a table row without a
  RowStatus column / without setting it to `createAndGo` or
  `createAndWait`.
- The `*PDUError.Index` tells you which varbind failed; the whole
  SET is atomic, so nothing was applied.

## tooBig

The response did not fit the message-size limit. Request fewer
varbinds per GET, or lower `maxRepetitions` in GETBULK. Walks trim
repetitions automatically. Agents cap responses with
`MaxMessageSize`.

## My walk ends early or returns nothing

- The subtree is outside your read view (walks skip out-of-view
  instances rather than erroring).
- You walked a scalar's object OID but the instance is `.0` — walk
  the parent, or GET the instance directly.
- The agent's GETNEXT ordering is broken (not this library): walks
  verify strict OID ordering and stop rather than loop.
- With SNMPv1, one missing object fails the whole request; use
  v2c/v3 where possible.

## Traps/informs are not arriving

- Receiver listening on the right address/port/transport (UDP
  162 conventionally)? `ListenNotifications` needs USM users
  configured to decode v3 notifications; undecodable ones are
  dropped silently.
- For configured notifications, check the target address tag
  matches the notify entry's tag, the params entry exists, and no
  filter profile excludes the trap OID.
- Informs: the sender retries per its timeout/retry policy and
  then errors; a slow receiver handler delays the acknowledgement
  (it is sent after the handler returns) and causes duplicates.
