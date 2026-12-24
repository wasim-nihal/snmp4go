# Examples

Runnable programs in the repository's `examples/` directory.

## Agent — `examples/agent`

A minimal agent serving a small custom MIB defined as Go objects
(temperature and mode scalars, an interface-like table with
RowStatus), over UDP and TCP on port 1161, for SNMPv1/v2c/v3.
Communities `public` (read) and `private` (read/write); USM user
`alice` (SHA-256/AES-128, passphrases `auth-password` /
`priv-password`).

```sh
go run ./examples/agent
snmpwalk -v2c -c public 127.0.0.1:1161 1.3.6.1.4.1.99999
snmpwalk -v3 -u alice -l authPriv -a SHA-256 -A auth-password \
    -x AES -X priv-password 127.0.0.1:1161 1.3.6.1.4.1.99999
```

## Manager — `examples/manager`

Polls the example agent over SNMPv3 authPriv: discovers the
engine ID, GETs `sysDescr`, bulk-walks the system group, SETs the
mode scalar and reads it back. Start the agent first:

```sh
go run ./examples/agent    # in another terminal
go run ./examples/manager
```

## Generated MIB — `examples/generated`

`example_mib.go` is the output of running `mib2go` on
`mib/testdata/EXAMPLE-MIB.mib` (package `generated`): OID
variables, enumeration constants, typed scalar fields, a sensor
table with RowStatus, and `NewExampleMIB()` / `Objects()` /
`Register(agent)`. It is exercised end to end by the test suite
(`mib/mib_test.go`), including creating a table row over SNMP
through the generated table. See
[Generating Go code from MIBs](../guide/mib-codegen.md) for how
to produce and use code like this from your own MIB.
