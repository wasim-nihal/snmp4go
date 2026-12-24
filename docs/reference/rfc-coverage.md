# RFC coverage

What is implemented, and where the gaps are. "Implemented" means
the behaviour exists and is covered by the test suite; it is not a
claim of formal conformance certification.

| Area | RFCs | Status |
|---|---|---|
| SNMPv1 | 1157 | Implemented, including coexistence error/exception mapping and generic-trap translation |
| SMIv2 | 2578, 2579, 2580 | Types and textual conventions used by the runtime and parser; RowStatus/StorageType/TestAndIncr. MIB constraints (ranges, SIZE) are not enforced |
| Protocol operations | 3416, 3417 | GET, GETNEXT, GETBULK, SET, traps, informs, Report; UDP and TCP transport mappings |
| SNMPv3 architecture | 3411, 3412, 3413 | Message processing, contexts, framework MIBs, notification originator/receiver. Proxy forwarder not implemented |
| USM | 3414 | MD5/SHA-1 auth, DES/AES-128 privacy, discovery, timeliness window, user cloning. **KeyChange not implemented** |
| SHA-2 auth | 7860 | SHA-224/256/384/512 |
| AES privacy | 3826 | AES-128; AES-192/256 via Blumenthal key extension (draft, interoperable with net-snmp/SNMP4J) |
| VACM | 3415 | Group/access/view selection with masks, live VACM MIB tables; programmatic policies are translated into VACM entries. Rows are volatile (no persistence) |
| Coexistence | 3584 | Community ↔ security-name mapping, v1 error/exception mapping, COMMUNITY-MIB |
| SNMP over TCP | 3430 | BER-framed messages, manager and agent |
| TARGET / NOTIFICATION MIBs | 3413 | Implemented over live state; `snmpTargetAddrExtTable` not implemented |
| MIB parsing | 2578–2580, 1155 (SMIv1) | Parser + `mib2go` code generator; see [limitations](limitations.md) |
| AgentX | 2741 | Not implemented |
| TLS/DTLS transport security (TSM) | 6353 | Not implemented |
| Diffie-Hellman key change | 2786 | Not implemented |

Interoperability harnesses run in CI: gosnmp as manager against
the snmp4go agent; net-snmp tools and an SNMP4J manager against
the snmp4go agent; and the snmp4go manager against net-snmp's
`snmpd` — across v1/v2c/v3 and the auth/priv combinations the
harnesses cover, over TCP and UDP. See the workflows in
`.github/workflows/` and `e2e/external/` in the repository for
exactly what is exercised.
