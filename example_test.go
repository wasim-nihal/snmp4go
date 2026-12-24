package snmp4go_test

import (
	"context"
	"fmt"
	"log"
	"net"

	snmp "github.com/wasim-nihal/snmp4go"
)

// ExampleNewAgent builds an agent serving a temperature scalar over
// SNMPv3 authPriv, then reads it back with a manager.
func ExampleNewAgent() {
	temperature := snmp.Int32Scalar(
		snmp.MustOID("1.3.6.1.4.1.99999.1.1"), snmp.ReadOnly, 42)
	alice := &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x01, 0x02, 0x03},
		System:   snmp.SystemConfig{Descr: "example device"},
		Users:    []*snmp.User{alice},
		UserPolicies: map[string]snmp.ViewPolicy{
			"alice": {Read: snmp.View{All: true}},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	agent.Register(temperature)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.ServeListener(ctx, ln)

	client, err := snmp.Dial(ctx, snmp.Target{
		Network: "tcp", Address: ln.Addr().String(),
		Version: snmp.Version3, User: alice,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	vbs, err := client.Get(ctx, temperature.InstanceOID())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("temperature:", vbs[0].Value.Int)
	// Output: temperature: 42
}

// ExampleClient_BulkWalkAll shows a manager polling an agent with
// GETBULK. It is compile-checked but not run (no Output comment).
func ExampleClient_BulkWalkAll() {
	ctx := context.Background()
	client, err := snmp.Dial(ctx, snmp.Target{
		Address: "192.0.2.1:161", Version: snmp.Version2c, Community: "public",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	vbs, err := client.BulkWalkAll(ctx, snmp.OIDSystem)
	if err != nil {
		log.Fatal(err)
	}
	for _, vb := range vbs {
		fmt.Println(vb.OID, vb.Value)
	}
}
