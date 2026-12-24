# Changelog

All notable user-visible changes to snmp4go are recorded here.
The project is pre-v1; APIs may change between releases.

## Unreleased

Initial development version:

- SNMPv1/v2c/v3 manager and agent over UDP and TCP, built from
  scratch with no third-party dependencies (requires Go 1.27+)
- USM authentication (MD5, SHA-1, SHA-224/256/384/512) and privacy
  (DES, AES-128/192/256), engine discovery and resynchronisation
- MIBs as Go objects: typed scalars, tables with RowStatus,
  virtual/custom managed objects, named contexts
- Atomic SET with two-phase commit (prepare/commit/undo/cleanup)
- View-based access control (VACM), with programmatic policies
  translated into the live VACM store
- Standard framework MIBs over live agent state (SNMPv2-MIB,
  FRAMEWORK, MPD, USM, VACM, TARGET, NOTIFICATION, COMMUNITY),
  including user cloning and remote configuration over SNMP
- Trap/inform sending (direct and via TARGET/NOTIFICATION
  configuration) and receiving
- MIB parser (SMIv1/SMIv2), name↔OID resolution, and the `mib2go`
  code generator
- User guide and documentation site
