# snmp4go

[![CI](https://github.com/wasim-nihal/snmp4go/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wasim-nihal/snmp4go/actions/workflows/ci.yml)
[![Docs](https://github.com/wasim-nihal/snmp4go/actions/workflows/docs.yml/badge.svg?branch=main)](https://wasim-nihal.github.io/snmp4go/)
[![Go Reference](https://pkg.go.dev/badge/github.com/wasim-nihal/snmp4go.svg)](https://pkg.go.dev/github.com/wasim-nihal/snmp4go)

A Go-native SNMP library for building **managers** and **agents**.
MIBs are implemented as **Go objects** — scalars, tables, or your
own types implementing one small interface — rather than lists of
OID callbacks. Textual MIB modules can be parsed and turned into
Go objects with the included `mib2go` code generator, and the same
parser provides name↔OID resolution for managers.

snmp4go is an independent implementation written from the SNMP
RFCs. It is not a port or clone of any other SNMP library; other
implementations appear in this documentation only as
interoperability and benchmarking counterparts.

> Status: pre-v1 (v0). Requires **Go 1.27 or later**. APIs may
> still change before v1 — see
> [versioning and stability](docs/reference/stability.md) and
> [known limitations](docs/reference/limitations.md).

**Documentation:** [user guide](https://wasim-nihal.github.io/snmp4go/) ·
[getting started](docs/getting-started.md) ·
[MIB parsing](docs/guide/mib-parsing.md) ·
[code generation](docs/guide/mib-codegen.md) ·
[API reference](https://pkg.go.dev/github.com/wasim-nihal/snmp4go)

## Install

```sh
go get github.com/wasim-nihal/snmp4go
```

No third-party dependencies.

## Features

- **SNMPv1, SNMPv2c and SNMPv3** (USM) over **UDP and TCP**
- Manager: `Get`, `GetNext`, `GetBulk`, `Set`, `Walk`, `BulkWalk`,
  trap/inform sending and receiving, engine discovery and
  resynchronisation, per-attempt timeouts and retries
- Agent: lexicographic GETNEXT/GETBULK, **atomic SET with two-phase
  commit**, RowStatus row creation, named contexts, view-based
  access control (VACM)
- **MIB parser and `mib2go` code generator** (SMIv1/SMIv2), plus
  runtime name↔OID resolution
- Standard framework MIBs over live agent state (SNMPv2-MIB,
  FRAMEWORK, MPD, USM, VACM, TARGET, NOTIFICATION, COMMUNITY) —
  users, views, communities and notification targets configurable
  over SNMP itself
- USM authentication MD5, SHA-1, SHA-224/256/384/512; privacy DES,
  AES-128/192/256
- Strict BER decoding, because agents parse untrusted network input

Not implemented: USM KeyChange, persistence of agent state,
AgentX, proxy forwarding, TLS/DTLS transport security. See
[known limitations](docs/reference/limitations.md).

## Agent example

```go
temperature := snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.1"), snmp.ReadOnly, 42)
mode := snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.2"), snmp.ReadWrite, 1,
	snmp.WithValidation(func(v int32) error {
		if v < 0 || v > 2 {
			return fmt.Errorf("mode must be 0, 1 or 2")
		}
		return nil
	}))

agent, err := snmp.NewAgent(snmp.AgentConfig{
	Communities: []snmp.Community{
		{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
	},
	Users: []*snmp.User{{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}},
})
if err != nil {
	log.Fatal(err)
}
agent.Register(temperature, mode)
log.Fatal(agent.ListenAndServe(context.Background(), "udp", ":1161"))
```

## Manager example

```go
client, err := snmp.Dial(ctx, snmp.Target{
	Address: "127.0.0.1:1161",
	Version: snmp.Version3,
	User: &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	},
})
if err != nil {
	log.Fatal(err)
}
defer client.Close()

vbs, err := client.Get(ctx, snmp.OIDSysDescr.Append(0))
if err != nil {
	log.Fatal(err)
}
fmt.Println(vbs[0].OID, vbs[0].Value)
err = client.BulkWalk(ctx, snmp.OIDSystem, 25, func(vb snmp.Varbind) error {
	fmt.Println(vb.OID, vb.Value)
	return nil
})
if err != nil {
	log.Fatal(err)
}
```

Runnable versions live in [`examples/agent`](examples/agent) and
[`examples/manager`](examples/manager); see
[examples](docs/reference/examples.md).

## Development

```sh
go test ./...
go vet ./...
./e2e/run.sh   # race detector + gosnmp interop
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

MIT — see [LICENSE](LICENSE).
