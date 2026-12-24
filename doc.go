// Package snmp4go is a from-scratch SNMP library for Go, for building
// both managers (command generators / notification receivers) and agents
// (command responders / notification originators). It is designed around
// Go interfaces, generics and context.Context, and implements the SNMP
// RFCs directly; it is not a port of any other implementation.
//
// It supports SNMPv1, SNMPv2c and SNMPv3 (USM) over UDP and TCP.
// MIBs are implemented as Go objects: see Scalar, Table and the
// ManagedObject interface. The mib subpackage parses textual SMIv1/SMIv2
// MIB modules, resolves names to OIDs, and generates Go managed objects
// (see also the mib2go command).
//
// Agents register the standard framework MIBs (SNMPv2-MIB system and
// snmp groups, SNMP-FRAMEWORK-MIB, SNMP-MPD-MIB,
// SNMP-USER-BASED-SM-MIB, SNMP-VIEW-BASED-ACM-MIB, SNMP-TARGET-MIB,
// SNMP-NOTIFICATION-MIB, SNMP-COMMUNITY-MIB) over their live state by
// default; access control is the live VACM store. SETs are atomic with
// two-phase commit. AccessControl is the replaceable policy seam, and
// ManagedObject is the extension seam for virtual subtrees and future
// AgentX/proxy forwarding. TLS/DTLS transport security (RFC 6353),
// AgentX (RFC 2741), proxy forwarding and USM KeyChange are not yet
// implemented.
//
// Security defaults: a USM user is served only at its configured
// security level, and users without an explicit view policy cannot read
// the credential-bearing community/target tables. See SECURITY.md in
// the repository.
//
// Relevant RFCs: 1157 (SNMPv1), 2578/2579/2580 (SMIv2), 3411-3418
// (SNMPv3 framework), 3430 (SNMP over TCP), 3584 (coexistence),
// 3826 (AES privacy), 7860 (SHA-2 authentication).
package snmp4go
