// Command agent is a minimal SNMP agent serving a small custom MIB
// defined as Go objects, over UDP and TCP, for SNMPv1/v2c/v3.
//
//	go run ./examples/agent
//	snmpwalk -v2c -c public 127.0.0.1:1161 1.3.6.1.4.1.99999
//	snmpwalk -v3 -u alice -l authPriv -a SHA-256 -A auth-password \
//	    -x AES -X priv-password 127.0.0.1:1161 1.3.6.1.4.1.99999
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"

	snmp "github.com/wasim-nihal/snmp4go"
)

func main() {
	// A scalar the application updates, and a read-write scalar with
	// validation. The instance OIDs are oid + ".0".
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

	// A conceptual table: entry .1, columns .2 (descr), .3 (speed),
	// .4 (admin status), .5 (RowStatus). Rows are indexed by one integer.
	interfaces := snmp.NewTable(snmp.MustOID("1.3.6.1.4.1.99999.2"), []snmp.Column{
		{ID: 2, Access: snmp.ReadCreate, Kind: snmp.KindOctetString},
		{ID: 3, Access: snmp.ReadOnly, Kind: snmp.KindGauge32},
		{ID: 4, Access: snmp.ReadWrite, Kind: snmp.KindInteger32},
		{ID: 5, Access: snmp.ReadCreate, Kind: snmp.KindInteger32, IsRowStatus: true},
	})
	interfaces.AddRow(snmp.OID{1}, map[uint32]snmp.Value{
		2: snmp.StringValue("eth0"),
		3: snmp.Gauge32Value(1000),
		4: snmp.Integer32Value(1),
		5: snmp.Integer32Value(snmp.RowStatusActive),
	})

	agent, err := snmp.NewAgent(snmp.AgentConfig{
		System: snmp.SystemConfig{
			Descr:    "snmp4go example agent",
			ObjectID: snmp.MustOID("1.3.6.1.4.1.99999"),
			Name:     "example",
		},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
			{Name: "private", Policy: snmp.ViewPolicy{
				Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
		},
		Users: []*snmp.User{{
			Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
			PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
		}},
		UserPolicies: map[string]snmp.ViewPolicy{
			"alice": {Read: snmp.View{All: true}, Write: snmp.View{All: true}},
		},
		Logger: log.Printf,
	})
	if err != nil {
		log.Fatal(err)
	}
	agent.Register(temperature, mode, interfaces)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	errs := make(chan error, 2)
	go func() { errs <- agent.ListenAndServe(ctx, "udp", ":1161") }()
	go func() { errs <- agent.ListenAndServe(ctx, "tcp", ":1161") }()
	log.Println("snmp4go example agent listening on udp/tcp :1161")
	if err := <-errs; err != nil {
		log.Fatal(err)
	}
}
