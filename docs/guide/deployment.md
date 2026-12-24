# Deployment and hardening

## An agent has an identity

An SNMP agent is not a stateless web service. Its engineID,
engineBoots, engineTime, sysUpTime and counters must be coherent
for a given agent identity: managers localise USM keys against
the engineID, detect restarts via engineBoots, and compute rates
from counters. If several replicas share one engineID behind a
load balancer, managers see boots/time and counters jumping
between replicas, and SETs land on whichever replica answered.

Practical consequences:

- **Monitoring many hosts/pods:** run one agent per host/pod, each
  with its own engineID, exposing that instance's data. Scale the
  **manager/poller** horizontally by sharding targets across
  poller replicas; pollers are stateless. This is the model SNMP
  was designed for.
- **One logical agent, highly available:** use leader election —
  one active replica owns the engineID and answers requests,
  standbys take over on failure, and only the leader sends
  notifications.
- Aggregating many sub-agents behind one master (AgentX, proxy
  forwarding) is **not implemented**; see
  [Known limitations](../reference/limitations.md).

## EngineID and engineBoots are your responsibility

The library does not persist agent state. In production:

- Set `AgentConfig.EngineID` explicitly, unique per agent, using
  your enterprise number. If empty, one is generated with
  enterprise 0 and a random suffix — fine for development, wrong
  for production, because it changes every restart and invalidates
  managers' localised keys.
- Persist `EngineBoots` and increment it on every restart, passing
  it in `AgentConfig.EngineBoots` (default 1). If boots does not
  increase, managers may reject messages as not-in-time-window or
  accept replayed ones.
- Configuration created remotely over SNMP (users, views,
  communities, targets) is held in memory and lost on restart.
  Treat programmatic configuration as the source of truth, or
  persist and replay remote changes in your application.

## Application data

Framework state (users, views, targets, counters) lives in the
agent's memory. Your application data does not have to: back
managed objects with your database, API or cache via
`VirtualObject` or `WithGetter` (see
[Building an agent](agent.md#virtual-and-external-data)), with a
short TTL cache if read volume demands it. Counters are
per-agent; aggregate them at the manager.

## Hardening checklist

- SNMPv3 authPriv with explicit, least-privilege views; no default
  communities (there are none unless you configure them). See
  [SNMPv3 and security](security.md#hardening-checklist).
- Keep framework MIBs out of general read views — a read-all view
  exposes the USM/VACM/community tables — or set
  `DisableFrameworkMIBs` if remote configuration is not needed.
- `MaxMessageSize` (default 65507) caps response size. Lower it if
  your network or managers require smaller messages; GETBULK
  responses are trimmed to fit, other oversized responses return
  `tooBig`.
- Set `AgentConfig.Logger` to capture dropped/failed requests
  (unknown community, authentication failures, malformed packets)
  into your logging system; it is called once per such request.
  There are no metrics hooks; the SNMP statistics counters in the
  framework MIBs are the health signal.
- The library does not rate-limit. If the agent is reachable from
  untrusted networks, filter source addresses at the network
  layer — UDP agents can otherwise be used for reflection.
- Bind deliberately: `ListenAndServe(ctx, "udp", "10.0.0.5:161")`
  or your own socket via `ServePacketConn`, rather than all
  interfaces by default. Ports below 1024 need privileges on
  Linux; use a high port plus a redirect, or grant
  `CAP_NET_BIND_SERVICE`.

## Shutdown

Cancel the serving context: the socket closes and
`ListenAndServe`/`ServePacketConn`/`ServeListener` return `nil`.
In-flight requests are not drained. Persist engineBoots (and any
remote configuration you care about) before exit, in your own
shutdown path.
