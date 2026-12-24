// Command agent is the snmp4go agent fixture for external interop
// tests (net-snmp and SNMP4J managers). It serves TCP and, where the
// environment allows, UDP on the same port.
//
//	agent -port 11611
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"

	snmp "github.com/wasim-nihal/snmp4go"
)

func main() {
	port := flag.Int("port", 11611, "port to listen on")
	rows := flag.Int("rows", 1, "rows in the example table")
	flag.Parse()

	users := []*snmp.User{
		{Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
			PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"},
		{Name: "bob", AuthProtocol: snmp.AuthMD5, AuthPassphrase: "auth-password",
			PrivProtocol: snmp.PrivDES, PrivPassphrase: "priv-password"},
		{Name: "carol", AuthProtocol: snmp.AuthSHA1, AuthPassphrase: "auth-password",
			PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"},
	}
	policies := map[string]snmp.ViewPolicy{}
	for _, u := range users {
		policies[u.Name] = snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}
	}
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x09, 0x09, 0x09},
		System:   snmp.SystemConfig{Descr: "snmp4go interop agent", Name: "interop"},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
			{Name: "private", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
		},
		Users: users, UserPolicies: policies,
		Logger: func(format string, args ...any) { log.Printf(format, args...) },
	})
	if err != nil {
		log.Fatal(err)
	}
	mode := snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.2"), snmp.ReadWrite, 1,
		snmp.WithValidation(func(v int32) error {
			if v < 0 || v > 2 {
				return fmt.Errorf("mode must be 0..2")
			}
			return nil
		}))
	table := snmp.NewTable(snmp.MustOID("1.3.6.1.4.1.99999.2"), []snmp.Column{
		{ID: 2, Access: snmp.ReadCreate, Kind: snmp.KindOctetString},
		{ID: 3, Access: snmp.ReadOnly, Kind: snmp.KindGauge32},
		{ID: 5, Access: snmp.ReadCreate, Kind: snmp.KindInteger32, IsRowStatus: true},
	})
	for i := 1; i <= *rows; i++ {
		table.AddRow(snmp.OID{uint32(i)}, map[uint32]snmp.Value{
			2: snmp.StringValue(fmt.Sprintf("eth%d", i)),
			3: snmp.Gauge32Value(uint32(i * 1000)),
			5: snmp.Integer32Value(snmp.RowStatusActive),
		})
	}
	agent.Register(
		snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.1"), snmp.ReadOnly, 42),
		mode, table,
	)

	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ctx := context.Background()
	if udp, err := net.ListenPacket("udp", addr); err == nil {
		go agent.ServePacketConn(ctx, udp)
		fmt.Println("listening udp", addr)
	} else {
		fmt.Println("udp unavailable:", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("listening tcp", addr)
	log.Fatal(agent.ServeListener(ctx, ln))
}
