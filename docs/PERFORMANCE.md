# Performance

Benchmarks and how to reproduce them. Numbers are from a single
machine and are indicative; run the benchmarks on your own
hardware before drawing conclusions for your deployment.

## Running the benchmarks

```sh
go test -run '^$' -bench . -benchmem   # codec, agent handling, client-server
cd e2e/interop && go run ./bench       # manager comparison vs gosnmp
./e2e/external/bench.sh                # SNMP4J manager, same measurements
```

- `bench_internal_test.go` measures encoding/decoding, in-process
  agent request handling, table walks, and client-server round
  trips.
- `e2e/interop/bench` compares the snmp4go and gosnmp managers
  against the same snmp4go agent (sequential v2c GET, v3 authPriv
  GET, BulkWalk of a 500-row table, parallel managers). Setting
  `SNMPD_ADDR=host:port` adds both managers against a net-snmp
  `snmpd`.
- `e2e/external/Snmp4jBench.java` mirrors those measurements for
  the SNMP4J manager (1 s warmup + 3 s measure per row, against
  the same agent fixture) and runs in CI. No SNMP4J numbers are
  quoted here yet; they will be added from CI runs.

## Methodology

Results below were measured on 2026-12-22 with Go 1.27.5 on
linux/amd64 (AMD EPYC, shared vCPU), loopback TCP, client and
agent on the same machine. Sequential single-connection
measurements are latency-bound (one outstanding request), not
throughput ceilings. Absolute values will differ on other
hardware; the comparisons against gosnmp and `snmpd` were run
back-to-back on the same machine and agent.

## Results (2026-12-22)

In-process (no sockets):

| Benchmark | ns/op | allocs/op |
|---|---:|---:|
| Encode GET (v2c, 1 varbind) | 710 | 21 |
| Decode GET (v2c) | 432 | 6 |
| Encode response (10 varbinds) | 5,951 | 164 |
| Agent handle GET v2c (decode + access control + lookup + encode) | 4,433 | 57 |
| Agent handle GETBULK (50 repetitions, 500-row table) | 483,953 | 3,870 |
| Agent walk 500-row table (1,500 varbinds) | 14.7 ms | 125,695 |

Client-server over loopback TCP (3 s per measurement):

| Measurement | ops/s |
|---|---:|
| snmp4go manager v2c GET | 38,965 |
| gosnmp manager v2c GET (same agent) | 33,971 |
| snmp4go manager v3 authPriv GET (SHA-256/AES) | 24,510 |
| gosnmp manager v3 authPriv GET (same agent) | 20,323 |
| snmp4go BulkWalk 500-row table | 58 walks/s |
| gosnmp BulkWalk 500-row table | 59 walks/s |
| snmp4go agent, 16 parallel managers | 45,744 |
| snmp4go manager v2c GET vs net-snmp snmpd | 15,675 |
| gosnmp manager v2c GET vs net-snmp snmpd | 14,638 |

On this setup, manager performance is comparable to gosnmp —
slightly ahead on sequential GET, level on bulk walks — and
in-process agent GET handling (~4.4 µs) is well below loopback
round-trip cost (~25 µs), so wire throughput here is dominated by
transport and round-trip latency rather than library code. That
last point is a property of this loopback setup; measure on your
own network.
