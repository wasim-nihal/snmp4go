# Security policy

## Supported versions

snmp4go is pre-v1. Security fixes are applied to the latest release
and to `main`. Once v1 is tagged, this section will list supported
release lines.

## Reporting a vulnerability

Please report vulnerabilities privately rather than in a public
issue: use GitHub's private vulnerability reporting for this
repository (Security tab → "Report a vulnerability"). Include the
SNMP version, security level and protocols involved, and a
reproduction if you have one. You should receive an acknowledgement
within a few days; please allow time for a fix before public
disclosure.

## Hardening notes for deployers

- **Prefer SNMPv3 authPriv** (SHA-256 or stronger, AES-128 or
  stronger) for anything beyond a trusted management network.
  Communities are cleartext passwords; MD5/DES exist only for
  interoperability with legacy equipment.
- **Set a stable `EngineID`** (with your real enterprise number) and
  persist `EngineBoots`, incrementing it on every restart. Managers
  localise USM keys against the engine ID, and timeliness/replay
  protection depends on boots/time being monotonic. The library does
  not yet persist these for you.
- **Scope views narrowly.** A USM user is served only at its
  configured security level, and users without an explicit policy
  cannot read the community/target credential tables — but an
  explicit `View{All: true}` includes the framework MIBs, so anyone
  with that view can read community strings and target security
  names, and anyone with write access to the USM/VACM tables can
  reconfigure the agent. Treat framework-MIB write access as
  administrative access.
- **USM replay window:** authenticated messages are accepted within
  a 150-second timeliness window (RFC 3414). A captured SET can be
  replayed inside that window; this is inherent to USM. Privacy
  (authPriv) prevents capture of contents but not replay of the
  ciphertext.
- **Remote configuration is volatile:** users, views, communities
  and targets created over SNMP, and cloned users' credentials, live
  in memory only and vanish on restart. USM KeyChange is not yet
  implemented, so cloned users' keys cannot be rotated over SNMP.
- **Resource bounds:** UDP request concurrency, TCP connection count
  and idle timeouts are bounded by default
  (`AgentConfig.MaxConcurrentRequests`, `MaxConnections`,
  `ReadTimeout`), and GETBULK generation is clamped to the response
  size limit. Still place agents behind network-level rate limiting
  where spoofed-source reflection is a concern.
- Passphrases must be at least 8 characters; use long, unique
  passphrases per user and per device.
