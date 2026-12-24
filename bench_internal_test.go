package snmp4go

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// Benchmarks for the hot paths: message codec, USM security, agent
// request handling (in-process, no sockets) and table walks.
// Run: go test -run '^$' -bench . -benchmem

func benchAgent(tb testing.TB) *Agent {
	tb.Helper()
	agent, err := NewAgent(AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x09, 0x09, 0x09},
		System:   SystemConfig{Descr: "bench agent", Name: "bench"},
		Communities: []Community{
			{Name: "public", Policy: ViewPolicy{Read: View{All: true}}},
			{Name: "private", Policy: ViewPolicy{Read: View{All: true}, Write: View{All: true}}},
		},
		Users: []*User{{Name: "alice", AuthProtocol: AuthSHA256,
			AuthPassphrase: "auth-password", PrivProtocol: PrivAES128,
			PrivPassphrase: "priv-password"}},
		UserPolicies: map[string]ViewPolicy{
			"alice": {Read: View{All: true}, Write: View{All: true}},
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	agent.Register(Int32Scalar(MustOID("1.3.6.1.4.1.99999.1.1"), ReadOnly, 42))
	return agent
}

func benchTableAgent(tb testing.TB, rows int) *Agent {
	tb.Helper()
	agent := benchAgent(tb)
	table := NewTable(MustOID("1.3.6.1.4.1.99999.2"), []Column{
		{ID: 2, Access: ReadCreate, Kind: KindOctetString},
		{ID: 3, Access: ReadOnly, Kind: KindGauge32},
		{ID: 5, Access: ReadCreate, Kind: KindInteger32, IsRowStatus: true},
	})
	for i := 1; i <= rows; i++ {
		table.AddRow(OID{uint32(i)}, map[uint32]Value{
			2: StringValue(fmt.Sprintf("eth%d", i)),
			3: Gauge32Value(uint32(i * 1000)),
			5: Integer32Value(RowStatusActive),
		})
	}
	agent.Register(table)
	return agent
}

func getRequest(version Version, community string, oids ...OID) []byte {
	msg := &Message{Version: version, Community: community, PDU: &PDU{Type: PDUGetRequest, RequestID: 1}}
	for _, oid := range oids {
		msg.PDU.Varbinds = append(msg.PDU.Varbinds, Varbind{OID: oid, Value: NullValue()})
	}
	data, err := msg.Encode()
	if err != nil {
		panic(err)
	}
	return data
}

func BenchmarkEncodeGetV2c(b *testing.B) {
	msg := &Message{Version: Version2c, Community: "public",
		PDU: &PDU{Type: PDUGetRequest, RequestID: 1, Varbinds: []Varbind{
			{OID: MustOID("1.3.6.1.2.1.1.1.0"), Value: NullValue()},
		}}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := msg.Encode(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeGetV2c(b *testing.B) {
	data := getRequest(Version2c, "public", MustOID("1.3.6.1.2.1.1.1.0"))
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if _, err := DecodeMessage(data, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeResponse10Varbinds(b *testing.B) {
	msg := &Message{Version: Version2c, Community: "public",
		PDU: &PDU{Type: PDUResponse, RequestID: 1}}
	for i := 0; i < 10; i++ {
		msg.PDU.Varbinds = append(msg.PDU.Varbinds, Varbind{
			OID:   MustOID(fmt.Sprintf("1.3.6.1.4.1.99999.2.1.3.%d", i+1)),
			Value: Gauge32Value(uint32(i * 1000)),
		})
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := msg.Encode(); err != nil {
			b.Fatal(err)
		}
	}
}

// Agent request handling in-process: decode, access control, managed
// object lookup, response encode. No socket involved.
func BenchmarkAgentHandleGetV2c(b *testing.B) {
	agent := benchAgent(b)
	packet := getRequest(Version2c, "public", MustOID("1.3.6.1.4.1.99999.1.1.0"))
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if resp := agent.handlePacket(ctx, packet, nil); resp == nil {
			b.Fatal("no response")
		}
	}
}

func BenchmarkAgentHandleGetBulkTable500(b *testing.B) {
	agent := benchTableAgent(b, 500)
	msg := &Message{Version: Version2c, Community: "public",
		PDU: &PDU{Type: PDUGetBulkRequest, RequestID: 1, MaxRepetitions: 50,
			Varbinds: []Varbind{{OID: MustOID("1.3.6.1.4.1.99999.2"), Value: NullValue()}}}}
	packet, err := msg.Encode()
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if resp := agent.handlePacket(ctx, packet, nil); resp == nil {
			b.Fatal("no response")
		}
	}
}

// Full walk of a 500-row table through repeated GETBULK handling,
// as a manager would drive it.
func BenchmarkAgentWalkTable500(b *testing.B) {
	agent := benchTableAgent(b, 500)
	ctx := context.Background()
	root := MustOID("1.3.6.1.4.1.99999.2")
	b.ReportAllocs()
	for b.Loop() {
		oid := root
		count := 0
		for {
			msg := &Message{Version: Version2c, Community: "public",
				PDU: &PDU{Type: PDUGetBulkRequest, RequestID: 1, MaxRepetitions: 50,
					Varbinds: []Varbind{{OID: oid, Value: NullValue()}}}}
			packet, _ := msg.Encode()
			resp := agent.handlePacket(ctx, packet, nil)
			decoded, err := DecodeMessage(resp, nil)
			if err != nil {
				b.Fatal(err)
			}
			done := true
			for _, vb := range decoded.PDU.Varbinds {
				if !vb.OID.HasPrefix(root) || vb.Value.Kind == KindEndOfMibView {
					continue
				}
				oid = vb.OID
				count++
				done = false
			}
			if done {
				break
			}
		}
		if count != 1500 {
			b.Fatalf("walked %d varbinds, want 1500", count)
		}
	}
}

// SNMPv3 authPriv request handling: HMAC-SHA256 verify, AES-128
// decrypt, handling, encrypt, sign.
func BenchmarkAgentHandleGetV3AuthPriv(b *testing.B) {
	agent := benchAgent(b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go agent.ServeListener(context.Background(), ln)
	client, err := Dial(context.Background(), Target{
		Network: "tcp", Address: ln.Addr().String(), Version: Version3,
		User: &User{Name: "alice", AuthProtocol: AuthSHA256,
			AuthPassphrase: "auth-password", PrivProtocol: PrivAES128,
			PrivPassphrase: "priv-password"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	ctx := context.Background()
	oid := MustOID("1.3.6.1.4.1.99999.1.1.0")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := client.Get(ctx, oid); err != nil {
			b.Fatal(err)
		}
	}
}

// Client-server GET over loopback TCP, SNMPv2c.
func BenchmarkClientServerGetV2cTCP(b *testing.B) {
	agent := benchAgent(b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go agent.ServeListener(context.Background(), ln)
	client, err := Dial(context.Background(), Target{
		Network: "tcp", Address: ln.Addr().String(), Version: Version2c,
		Community: "public", Timeout: 5 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	ctx := context.Background()
	oid := MustOID("1.3.6.1.4.1.99999.1.1.0")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := client.Get(ctx, oid); err != nil {
			b.Fatal(err)
		}
	}
}

// Parallel managers against one agent: measures contention in the
// agent (registry, VACM, counters) under concurrent load.
func BenchmarkClientServerGetV2cTCPParallel(b *testing.B) {
	agent := benchAgent(b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go agent.ServeListener(context.Background(), ln)
	ctx := context.Background()
	oid := MustOID("1.3.6.1.4.1.99999.1.1.0")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		client, err := Dial(ctx, Target{
			Network: "tcp", Address: ln.Addr().String(), Version: Version2c,
			Community: "public", Timeout: 5 * time.Second,
		})
		if err != nil {
			b.Fatal(err)
		}
		defer client.Close()
		for pb.Next() {
			if _, err := client.Get(ctx, oid); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkOIDCompare(b *testing.B) {
	a := MustOID("1.3.6.1.4.1.99999.2.1.3.499")
	c := MustOID("1.3.6.1.4.1.99999.2.1.3.500")
	b.ReportAllocs()
	for b.Loop() {
		_ = a.Compare(c)
	}
}

func BenchmarkParseOID(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseOID("1.3.6.1.4.1.99999.2.1.3.499"); err != nil {
			b.Fatal(err)
		}
	}
}
