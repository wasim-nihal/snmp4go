// Command manager is the snmp4go manager fixture for external
// interop tests: it exercises an independent agent (net-snmp's
// snmpd) over v1, v2c and v3.
//
//	manager -addr 127.0.0.1:11612 -network tcp
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

var failures int

func check(name string, err error) {
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		failures++
	} else {
		fmt.Printf("ok   %s\n", name)
	}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:11612", "agent address")
	network := flag.String("network", "tcp", "udp or tcp")
	flag.Parse()
	ctx := context.Background()

	exercise := func(name string, target snmp.Target, bulk bool) {
		target.Network = *network
		target.Address = *addr
		target.Timeout = 3 * time.Second
		target.Retries = 1
		client, err := snmp.Dial(ctx, target)
		if err != nil {
			check(name+" dial", err)
			return
		}
		defer client.Close()
		vbs, err := client.Get(ctx, snmp.OIDSysDescr.Append(0))
		if err == nil && (len(vbs) != 1 || vbs[0].Value.Kind != snmp.KindOctetString) {
			err = fmt.Errorf("unexpected sysDescr %v", vbs)
		}
		check(name+" GET sysDescr", err)
		all, err := client.WalkAll(ctx, snmp.OIDSystem)
		if err == nil && len(all) < 7 {
			err = fmt.Errorf("system walk returned %d varbinds", len(all))
		}
		check(name+" walk system", err)
		if bulk {
			all, err = client.BulkWalkAll(ctx, snmp.OIDSystem)
			if err == nil && len(all) < 7 {
				err = fmt.Errorf("bulk walk returned %d varbinds", len(all))
			}
			check(name+" bulk walk system", err)
		}
		_, err = client.Set(ctx, snmp.Varbind{
			OID: snmp.OIDSysLocation.Append(0), Value: snmp.StringValue("interop-lab"),
		})
		check(name+" SET sysLocation", err)
	}

	exercise("snmp4go manager v1", snmp.Target{Version: snmp.Version1, Community: "private"}, false)
	exercise("snmp4go manager v2c", snmp.Target{Version: snmp.Version2c, Community: "private"}, true)
	exercise("snmp4go manager v3 SHA256/AES", snmp.Target{
		Version: snmp.Version3,
		User: &snmp.User{Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128,
			PrivPassphrase: "priv-password"},
	}, true)

	if failures > 0 {
		fmt.Printf("%d manager checks FAILED\n", failures)
		os.Exit(1)
	}
	fmt.Println("all snmp4go manager checks passed")
}
