// Command manager polls an agent: it GETs sysDescr, walks the
// system group, and SETs the example agent's mode scalar.
//
//	go run ./examples/agent   (in another terminal)
//	go run ./examples/manager
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := snmp.Dial(ctx, snmp.Target{
		Network: "udp",
		Address: "127.0.0.1:1161",
		Version: snmp.Version3,
		Timeout: 2 * time.Second,
		Retries: 1,
		User: &snmp.User{
			Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
			PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	fmt.Printf("discovered engine ID: %x\n", client.EngineID())

	vbs, err := client.Get(ctx, snmp.OIDSysDescr.Append(0))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(vbs[0])

	fmt.Println("system group:")
	err = client.BulkWalk(ctx, snmp.OIDSystem, 10, func(vb snmp.Varbind) error {
		fmt.Println(" ", vb)
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}

	modeOID := snmp.MustOID("1.3.6.1.4.1.99999.1.2.0")
	if _, err := client.Set(ctx, snmp.Varbind{OID: modeOID, Value: snmp.Integer32Value(2)}); err != nil {
		log.Fatal(err)
	}
	vbs, err = client.Get(ctx, modeOID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("mode after SET:", vbs[0])
}
