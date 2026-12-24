# Getting started

## Install

```sh
go get github.com/wasim-nihal/snmp4go
```

Requires **Go 1.27 or later** (the `go` directive in the module's
`go.mod`). The library has no third-party dependencies.

## Your first agent

An agent serves *managed objects*. Start with two scalars — a
read-only temperature and a read-write mode with validation — and
communities to access them with:

```go
package main

import (
	"context"
	"fmt"
	"log"

	snmp "github.com/wasim-nihal/snmp4go"
)

func main() {
	temperature := snmp.Int32Scalar(
		snmp.MustOID("1.3.6.1.4.1.99999.1.1"), snmp.ReadOnly, 42)
	mode := snmp.Int32Scalar(
		snmp.MustOID("1.3.6.1.4.1.99999.1.2"), snmp.ReadWrite, 1,
		snmp.WithValidation(func(v int32) error {
			if v < 0 || v > 2 {
				return fmt.Errorf("mode must be 0, 1 or 2")
			}
			return nil
		}))

	agent, err := snmp.NewAgent(snmp.AgentConfig{
		System: snmp.SystemConfig{Descr: "my device", Name: "device-1"},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
			{Name: "private", Policy: snmp.ViewPolicy{
				Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	agent.Register(temperature, mode)

	// Your application updates values through the scalar handles:
	temperature.SetValue(43)

	log.Fatal(agent.ListenAndServe(context.Background(), "udp", ":1161"))
}
```

The system group (`sysDescr`, `sysUpTime`, …) and the standard
[framework MIBs](guide/framework-mibs.md) are registered
automatically. Run the program, then query it with any SNMP tool:

```sh
snmpget -v2c -c public 127.0.0.1:1161 1.3.6.1.4.1.99999.1.1.0
```

```text
iso.3.6.1.4.1.99999.1.1.0 = INTEGER: 43
```

(The exact prefix depends on your tool's MIB configuration; with
`MIBS=""` net-snmp prints the numeric OID.)

```sh
snmpwalk -v2c -c public 127.0.0.1:1161 1.3.6.1.2.1.1
```

```text
iso.3.6.1.2.1.1.1.0 = STRING: "my device"
iso.3.6.1.2.1.1.2.0 = OID: iso.3.6.1.4.1.0
iso.3.6.1.2.1.1.3.0 = Timeticks: (1234) 0:00:12.34
iso.3.6.1.2.1.1.4.0 = STRING: ""
iso.3.6.1.2.1.1.5.0 = STRING: "device-1"
...
```

`sysUpTime` counts from agent start, so its value will differ. The
walk continues through `sysORTable`, which lists the framework
modules the agent implements.

## Your first manager

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

func main() {
	ctx := context.Background()
	client, err := snmp.Dial(ctx, snmp.Target{
		Address: "127.0.0.1:1161", Version: snmp.Version2c,
		Community: "private", Timeout: 2 * time.Second, Retries: 1,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	vbs, err := client.Get(ctx, snmp.MustOID("1.3.6.1.4.1.99999.1.1.0"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("temperature:", vbs[0].Value.Int)

	all, err := client.BulkWalkAll(ctx, snmp.OIDSystem)
	if err != nil {
		log.Fatal(err)
	}
	for _, vb := range all {
		fmt.Println(vb.OID, vb.Value)
	}

	_, err = client.Set(ctx, snmp.Varbind{
		OID:   snmp.MustOID("1.3.6.1.4.1.99999.1.2.0"),
		Value: snmp.Integer32Value(2),
	})
	if err != nil {
		log.Fatal(err)
	}
}
```

## SNMPv3

Add a user to the agent configuration and use it from the manager.
Engine discovery, boots/time synchronisation and Report handling
are automatic:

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

```go
client, err := snmp.Dial(ctx, snmp.Target{
	Address: "127.0.0.1:1161", Version: snmp.Version3,
	User: &snmp.User{
			Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	},
})
if err != nil {
	log.Fatal(err)
}
defer client.Close()
fmt.Printf("engine ID: %x\n", client.EngineID())
```

See [SNMPv3 and security](guide/security.md) for views, VACM and
remote user management, [Building an agent](guide/agent.md) and
[Building a manager](guide/manager.md) for the full guides, and
[Examples](reference/examples.md) for runnable programs in the
repository.
