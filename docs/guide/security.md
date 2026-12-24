# SNMPv3 and security

## USM users

```go
cfg := snmp.AgentConfig{
	Users: []*snmp.User{{
		Name: "alice", AuthProtocol: snmp.AuthSHA256,
		AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}},
	UserPolicies: map[string]snmp.ViewPolicy{
		"alice": {Read: snmp.View{All: true}, Write: snmp.View{All: true}},
	},
}
agent, err := snmp.NewAgent(cfg)
if err != nil {
	log.Fatal(err)
}
_ = agent
```

Authentication: `AuthMD5`, `AuthSHA1`, `AuthSHA224`, `AuthSHA256`,
`AuthSHA384`, `AuthSHA512` (RFC 3414, RFC 7860). Privacy:
`PrivDES`, `PrivAES128` (RFC 3826), `PrivAES192`, `PrivAES256`
(Blumenthal key extension, as used by net-snmp and SNMP4J; not an
IETF standard). Passphrases must be at least 8 characters; invalid
user configuration is rejected by `NewAgent`/`Dial`.

Prefer SHA-256 or stronger with AES-128 or stronger for new
deployments. MD5/DES exist for interoperability with legacy
equipment.

### Security level is derived from the user

There is no separate level setting. A user's level follows from
its protocols, on both agent and manager:

| AuthProtocol | PrivProtocol | Level |
|---|---|---|
| `AuthNone` | — | `noAuthNoPriv` |
| set | `PrivNone` | `authNoPriv` |
| set | set | `authPriv` |

Privacy without authentication is not a valid USM combination.
Configure the same user (name, protocols, passphrases) on both
sides; a mismatch fails as described below.

## Discovery, timeliness, and failure behaviour

Engine discovery, boots/time synchronisation, the 150-second
timeliness window and Report PDUs are handled by the library.
What the manager observes when things are wrong:

- **Unknown user / wrong auth passphrase**: the agent returns a
  Report (`usmStatsUnknownUserNames` / `usmStatsWrongDigests`);
  `Dial` (discovery) or the request fails with an error naming
  the Report counter. It does not silently fall back to a lower
  level.
- **Wrong privacy passphrase**: decryption fails; expect a Report
  (`usmStatsDecryptionErrors`) or a timeout, depending on where
  it is detected.
- **Agent restarted** (boots/time changed): the first request
  gets a not-in-time-window Report, the client resynchronises and
  retries once automatically.
- **EngineID changed**: keys are localised against the engineID,
  so a new engineID invalidates every manager's keys for that
  agent. Keep the engineID stable (see
  [Deployment and hardening](deployment.md)).

## Views and VACM

Access control is view-based (RFC 3415). A `View` is a set of
included/excluded subtrees; the longest matching subtree decides,
exclusion wins ties. The zero `View` allows **nothing** — full-tree
access is always explicit:

```go
readAll := snmp.View{All: true} // everything
systemOnly := snmp.View{Included: []snmp.OID{snmp.OIDSystem}}
privateOID := snmp.MustOID("1.3.6.1.4.1.99999.9")
allButPrivate := snmp.View{All: true, Excluded: []snmp.OID{privateOID}}
_, _, _ = readAll, systemOnly, allButPrivate
```

Programmatic `ViewPolicy` configuration (per community and per
user) is translated into VACM entries at startup, and the live
VACM store is the access-control engine. That means:

- the VACM tables (`vacmSecurityToGroupTable`, `vacmAccessTable`,
  `vacmViewTreeFamilyTable`) can be inspected with standard tools
- SETs to those tables take effect immediately
- communities map to a security name (RFC 3584), so a community
  created over SNMP inherits that name's views

GETNEXT/GETBULK skip out-of-view instances rather than revealing
them. Users without an explicit policy get read access to the
whole tree and no write access — set explicit policies in
production. A custom `AccessControl` implementation can replace
VACM entirely.

!!! warning "Scope framework-MIB views deliberately"
    A read-all view includes the framework MIBs: USM user table,
    VACM tables, community table. That exposes your security
    configuration (user names, protocols, view definitions —
    not passphrases) to anyone with that view. Give operational
    users the subtrees they need, and reserve framework-MIB
    access for administrators. See
    [Deployment and hardening](deployment.md).

## Remote user management

Because the USM MIB is live, users can be cloned, changed and
destroyed over SNMP following the RFC 3414 cloning procedure.
With net-snmp's standard tooling, for example:

```sh
snmpusm -v3 -u alice -l authPriv -a SHA-256 -A auth-password \
  -x AES -X priv-password 127.0.0.1:1161 cloneFrom bob alice
```

(This is standard net-snmp usage; cloning itself is tested
through the Go manager in the test suite, but this exact command
is not part of CI.)

The clone inherits protocols and passphrases and is mapped into
the source user's VACM group, so it is usable immediately.
Known gap: the KeyChange columns are not implemented, so a cloned
user's keys cannot be rotated over SNMP — change passphrases
programmatically or recreate the user. Remotely created users are
volatile: they do not survive an agent restart.

## Communities

Communities are supported for v1/v2c, with the same view policies.
There are **no default communities**: if you configure none,
v1/v2c requests are dropped. Treat community strings as cleartext
passwords: prefer SNMPv3 authPriv wherever the equipment allows
it, and scope community views as narrowly as possible. An unknown
community is silently dropped, so from the manager it looks like
a timeout.

## Hardening checklist

- SNMPv3 authPriv (SHA-256+/AES-128+) for anything beyond a lab
  network; unique passphrases per user, at least 8 characters —
  use long random ones.
- Explicit `UserPolicies`/community policies with least-privilege
  views; do not rely on the default read-all user policy.
- Keep framework MIBs out of general read views (above), or set
  `DisableFrameworkMIBs` if you do not need remote configuration.
- Stable, unique `EngineID`; persist and increment `EngineBoots`
  across restarts (your application's job — see
  [Deployment and hardening](deployment.md)).
- No default communities; if v1/v2c must be enabled, scope them
  read-only to the minimum subtree.
- Consider source-address filtering at the network layer; the
  library does not rate-limit requests.
