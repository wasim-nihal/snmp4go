package snmp4go_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

var (
	oidTemp  = snmp.MustOID("1.3.6.1.4.1.99999.1.1")
	oidMode  = snmp.MustOID("1.3.6.1.4.1.99999.1.2")
	oidTable = snmp.MustOID("1.3.6.1.4.1.99999.2")
)

func testAgent(t *testing.T) (*snmp.Agent, *snmp.Scalar[int32], *snmp.Table) {
	t.Helper()
	mode := snmp.Int32Scalar(oidMode, snmp.ReadWrite, 1,
		snmp.WithValidation(func(v int32) error {
			if v < 0 || v > 2 {
				return fmt.Errorf("mode must be 0..2")
			}
			return nil
		}))
	table := snmp.NewTable(oidTable, []snmp.Column{
		{ID: 2, Access: snmp.ReadCreate, Kind: snmp.KindOctetString},
		{ID: 3, Access: snmp.ReadOnly, Kind: snmp.KindGauge32},
		{ID: 4, Access: snmp.ReadWrite, Kind: snmp.KindInteger32},
		{ID: 5, Access: snmp.ReadCreate, Kind: snmp.KindInteger32, IsRowStatus: true},
	})
	table.AddRow(snmp.OID{1}, map[uint32]snmp.Value{
		2: snmp.StringValue("eth0"), 3: snmp.Gauge32Value(1000),
		4: snmp.Integer32Value(1), 5: snmp.Integer32Value(snmp.RowStatusActive),
	})
	table.AddRow(snmp.OID{2}, map[uint32]snmp.Value{
		2: snmp.StringValue("eth1"), 3: snmp.Gauge32Value(10000),
		4: snmp.Integer32Value(2), 5: snmp.Integer32Value(snmp.RowStatusActive),
	})

	agent, err := snmp.NewAgent(snmp.AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x01, 0x02, 0x03},
		System:   snmp.SystemConfig{Descr: "test agent", Name: "testbox"},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
			{Name: "private", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
			{Name: "limited", Policy: snmp.ViewPolicy{
				Read: snmp.View{Included: []snmp.OID{snmp.OIDSystem}},
			}},
		},
		Users: []*snmp.User{{
			Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
			PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
		}},
		UserPolicies: map[string]snmp.ViewPolicy{
			"alice": {Read: snmp.View{All: true}, Write: snmp.View{All: true}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent.Register(
		snmp.Int32Scalar(oidTemp, snmp.ReadOnly, 42),
		mode,
		table,
	)
	return agent, mode, table
}

// serveAgent serves over TCP. (The development sandbox used to build
// this library blocks UDP sendto; the UDP path is covered by
// TestServePacketConn with an in-memory PacketConn, and the protocol
// handling above the transport is identical.)
func serveAgent(t *testing.T, agent *snmp.Agent) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go agent.ServeListener(ctx, ln)
	return ln.Addr().String()
}

func dial(t *testing.T, target snmp.Target) *snmp.Client {
	t.Helper()
	if target.Timeout == 0 {
		target.Timeout = time.Second
	}
	if target.Network == "" {
		target.Network = "tcp"
	}
	client, err := snmp.Dial(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestOID(t *testing.T) {
	a := snmp.MustOID("1.3.6.1.2.1.1.1.0")
	b := snmp.MustOID("1.3.6.1.2.1.1.2.0")
	if a.Compare(b) >= 0 || b.Compare(a) <= 0 || !a.Equal(a.Clone()) {
		t.Fatal("OID ordering broken")
	}
	if _, err := snmp.ParseOID("3.1.2"); err == nil {
		t.Fatal("expected error for first arc > 2")
	}
	if _, err := snmp.ParseOID("1.40.1"); err == nil {
		t.Fatal("expected error for second arc >= 40")
	}
}

func TestMessageRoundTripV2c(t *testing.T) {
	msg := &snmp.Message{
		Version: snmp.Version2c, Community: "public",
		PDU: &snmp.PDU{
			Type: snmp.PDUGetBulkRequest, RequestID: 7,
			NonRepeaters: 1, MaxRepetitions: 10,
			Varbinds: []snmp.Varbind{{OID: snmp.OIDSystem, Value: snmp.NullValue()}},
		},
	}
	data, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := snmp.DecodeMessage(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.PDU.NonRepeaters != 1 || got.PDU.MaxRepetitions != 10 ||
		!got.PDU.Varbinds[0].OID.Equal(snmp.OIDSystem) {
		t.Fatalf("round trip mismatch: %+v", got.PDU)
	}
}

func TestMessageRoundTripV3AuthPriv(t *testing.T) {
	user := &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}
	engineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x01}
	msg := &snmp.Message{
		Version: snmp.Version3, MsgID: 99, Reportable: true,
		EngineID: engineID, EngineBoots: 3, EngineTime: 1234,
		ContextEngineID: engineID, User: user,
		PDU: &snmp.PDU{
			Type: snmp.PDUSetRequest, RequestID: 5,
			Varbinds: []snmp.Varbind{{OID: oidMode.Append(0), Value: snmp.Integer32Value(2)}},
		},
	}
	data, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := snmp.DecodeMessage(data, map[string]*snmp.User{"alice": user})
	if err != nil {
		t.Fatal(err)
	}
	if got.PDU.Varbinds[0].Value.Int != 2 || got.Level != snmp.AuthPriv {
		t.Fatalf("round trip mismatch: %+v level %s", got.PDU, got.Level)
	}
	// Tampering must fail authentication.
	data[len(data)-1] ^= 0xff
	if _, err := snmp.DecodeMessage(data, map[string]*snmp.User{"alice": user}); err == nil {
		t.Fatal("expected authentication failure after tampering")
	} else {
		var secErr *snmp.SecurityError
		if !errors.As(err, &secErr) || !secErr.Counter.Equal(snmp.OIDUsmWrongDigests) {
			t.Fatalf("expected wrongDigests SecurityError, got %v", err)
		}
	}
}

// FuzzDecodeMessage feeds arbitrary bytes to the decoder; it must
// never panic, since agents parse untrusted network input.
func FuzzDecodeMessage(f *testing.F) {
	user := &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}
	seed := &snmp.Message{
		Version: snmp.Version2c, Community: "public",
		PDU: &snmp.PDU{
			Type: snmp.PDUGetRequest, RequestID: 1,
			Varbinds: []snmp.Varbind{{OID: snmp.OIDSysDescr.Append(0), Value: snmp.NullValue()}},
		},
	}
	if data, err := seed.Encode(); err == nil {
		f.Add(data)
	}
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x03})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = snmp.DecodeMessage(data, map[string]*snmp.User{"alice": user})
	})
}

func TestManagerAgentV2c(t *testing.T) {
	agent, mode, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})

	vbs, err := client.Get(ctx, snmp.OIDSysDescr.Append(0), oidTemp.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if string(vbs[0].Value.Bytes) != "test agent" || vbs[1].Value.Int != 42 {
		t.Fatalf("unexpected GET result: %v", vbs)
	}

	// Missing instance vs missing object.
	vbs, err = client.Get(ctx, oidTemp.Append(5), snmp.MustOID("1.3.6.1.4.1.99999.9.9.0"))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindNoSuchInstance || vbs[1].Value.Kind != snmp.KindNoSuchObject {
		t.Fatalf("unexpected exception values: %v", vbs)
	}

	// Walk the custom subtree: temp, mode, then table column-major.
	all, err := client.BulkWalkAll(ctx, snmp.MustOID("1.3.6.1.4.1.99999"))
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2+8 {
		t.Fatalf("walk returned %d varbinds, want 10: %v", len(all), all)
	}
	for i := 1; i < len(all); i++ {
		if all[i].OID.Compare(all[i-1].OID) <= 0 {
			t.Fatalf("walk out of order at %d: %v", i, all)
		}
	}

	// SET with validation, via the write community.
	writer := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})
	if _, err := writer.Set(ctx, snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(2)}); err != nil {
		t.Fatal(err)
	}
	if mode.Value() != 2 {
		t.Fatalf("mode = %d, want 2", mode.Value())
	}
	// Atomicity: second varbind invalid => first must not change.
	_, err = writer.Set(ctx,
		snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(0)},
		snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(9)},
	)
	var pduErr *snmp.PDUError
	if !errors.As(err, &pduErr) || pduErr.Status != snmp.ErrWrongValue || pduErr.Index != 2 {
		t.Fatalf("expected wrongValue at index 2, got %v", err)
	}
	if mode.Value() != 2 {
		t.Fatalf("SET was not atomic: mode = %d, want 2", mode.Value())
	}
	// Read-only community cannot write.
	if _, err := client.Set(ctx, snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(0)}); err == nil {
		t.Fatal("expected SET via public to fail")
	}
}

func TestTableRowStatus(t *testing.T) {
	agent, _, table := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	writer := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})

	rowStatus3 := table.ColumnOID(5).Append(3)
	descr3 := table.ColumnOID(2).Append(3)
	if _, err := writer.Set(ctx,
		snmp.Varbind{rowStatus3, snmp.Integer32Value(snmp.RowStatusCreateAndGo)},
		snmp.Varbind{descr3, snmp.StringValue("eth2")},
	); err != nil {
		t.Fatal(err)
	}
	vbs, err := writer.Get(ctx, descr3, rowStatus3)
	if err != nil {
		t.Fatal(err)
	}
	if string(vbs[0].Value.Bytes) != "eth2" || vbs[1].Value.Int != snmp.RowStatusActive {
		t.Fatalf("created row wrong: %v", vbs)
	}
	if _, err := writer.Set(ctx,
		snmp.Varbind{rowStatus3, snmp.Integer32Value(snmp.RowStatusDestroy)}); err != nil {
		t.Fatal(err)
	}
	vbs, err = writer.Get(ctx, descr3)
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindNoSuchInstance {
		t.Fatalf("destroyed row still readable: %v", vbs)
	}
}

func TestViewRestriction(t *testing.T) {
	agent, _, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	limited := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "limited"})

	vbs, err := limited.Get(ctx, oidTemp.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindNoSuchObject {
		t.Fatalf("out-of-view GET leaked: %v", vbs)
	}
	all, err := limited.WalkAll(ctx, snmp.MustOID("1.3.6.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, vb := range all {
		if !vb.OID.HasPrefix(snmp.OIDSystem) {
			t.Fatalf("walk leaked out-of-view OID %s", vb.OID)
		}
	}
	if len(all) == 0 {
		t.Fatal("limited walk returned nothing, want system group")
	}
}

func TestManagerAgentV1(t *testing.T) {
	agent, _, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version1, Community: "public"})

	vbs, err := client.Get(ctx, oidTemp.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Int != 42 {
		t.Fatalf("v1 GET = %v", vbs)
	}
	// v1 has no exception values: missing object => noSuchName error.
	_, err = client.Get(ctx, snmp.MustOID("1.3.6.1.4.1.99999.9.9.0"))
	var pduErr *snmp.PDUError
	if !errors.As(err, &pduErr) || pduErr.Status != snmp.ErrNoSuchName {
		t.Fatalf("expected noSuchName, got %v", err)
	}
	if _, err := client.GetBulk(ctx, 0, 5, snmp.OIDSystem); err == nil {
		t.Fatal("expected GETBULK to be rejected for v1")
	}
}

func TestManagerAgentV3(t *testing.T) {
	agent, mode, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	user := &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: user})
	if len(client.EngineID()) == 0 {
		t.Fatal("engine discovery did not populate engine ID")
	}
	vbs, err := client.Get(ctx, oidTemp.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Int != 42 {
		t.Fatalf("v3 GET = %v", vbs)
	}
	if _, err := client.Set(ctx, snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(0)}); err != nil {
		t.Fatal(err)
	}
	if mode.Value() != 0 {
		t.Fatalf("v3 SET did not apply, mode = %d", mode.Value())
	}

	// Wrong passphrase must not succeed.
	bad := &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "wrong-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}
	badClient, err := snmp.Dial(ctx, snmp.Target{
		Network: "tcp", Address: addr, Version: snmp.Version3, User: bad, Timeout: 300 * time.Millisecond,
	})
	if err == nil {
		defer badClient.Close()
		if _, err := badClient.Get(ctx, oidTemp.Append(0)); err == nil {
			t.Fatal("GET with wrong passphrase succeeded")
		}
	}
}

func TestManagerAgentTCP(t *testing.T) {
	agent, _, _ := testAgent(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.ServeListener(ctx, ln)

	client := dial(t, snmp.Target{
		Network: "tcp", Address: ln.Addr().String(),
		Version: snmp.Version2c, Community: "public",
	})
	vbs, err := client.Get(ctx, oidTemp.Append(0), snmp.OIDSysName.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Int != 42 || string(vbs[1].Value.Bytes) != "testbox" {
		t.Fatalf("TCP GET = %v", vbs)
	}
	// Second request on the same connection (framing check).
	all, err := client.WalkAll(ctx, snmp.OIDSystem)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 32 {
		t.Fatalf("system walk over TCP returned %d, want 32", len(all))
	}
}

// fakePacketConn is an in-memory net.PacketConn: tests queue inbound
// packets and capture outbound ones. It exercises the UDP serving
// paths without a real socket.
type fakePacketConn struct {
	inbound  chan fakePacket
	outbound chan fakePacket
	closed   chan struct{}
}

type fakePacket struct {
	data []byte
	addr net.Addr
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		inbound:  make(chan fakePacket, 16),
		outbound: make(chan fakePacket, 16),
		closed:   make(chan struct{}),
	}
}

func (f *fakePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case pkt := <-f.inbound:
		return copy(b, pkt.data), pkt.addr, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	f.outbound <- fakePacket{append([]byte(nil), b...), addr}
	return len(b), nil
}

func (f *fakePacketConn) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func (f *fakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 161}
}
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestServePacketConn(t *testing.T) {
	agent, _, _ := testAgent(t)
	pc := newFakePacketConn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.ServePacketConn(ctx, pc)

	req := &snmp.Message{
		Version: snmp.Version2c, Community: "public",
		PDU: &snmp.PDU{
			Type: snmp.PDUGetRequest, RequestID: 42,
			Varbinds: []snmp.Varbind{{OID: oidTemp.Append(0), Value: snmp.NullValue()}},
		},
	}
	data, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	pc.inbound <- fakePacket{data, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50000}}
	select {
	case pkt := <-pc.outbound:
		resp, err := snmp.DecodeMessage(pkt.data, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.PDU.RequestID != 42 || resp.PDU.Varbinds[0].Value.Int != 42 {
			t.Fatalf("unexpected UDP response: %+v", resp.PDU)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no response from ServePacketConn")
	}
}

func TestNotifications(t *testing.T) {
	pc := newFakePacketConn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	received := make(chan *snmp.Message, 2)
	go snmp.ServeNotifications(ctx, pc, nil, func(_ context.Context, msg *snmp.Message, _ net.Addr) {
		received <- msg
	})

	// Build trap and inform messages the way Agent.Notify does, then
	// inject them as inbound packets.
	for i, kind := range []snmp.PDUType{snmp.PDUTrapV2, snmp.PDUInformRequest} {
		msg := &snmp.Message{
			Version: snmp.Version2c, Community: "public",
			PDU: &snmp.PDU{
				Type: kind, RequestID: int32(100 + i),
				Varbinds: []snmp.Varbind{
					{OID: snmp.OIDSysUpTime.Append(0), Value: snmp.TimeTicksValue(12345)},
					{OID: snmp.OIDSnmpTrapOID, Value: snmp.OIDValue(snmp.OIDLinkDown)},
				},
			},
		}
		data, err := msg.Encode()
		if err != nil {
			t.Fatal(err)
		}
		pc.inbound <- fakePacket{data, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50001}}

		select {
		case got := <-received:
			if got.PDU.Type != kind {
				t.Fatalf("notification %d type = %s, want %s", i, got.PDU.Type, kind)
			}
			if !got.PDU.Varbinds[1].OID.Equal(snmp.OIDSnmpTrapOID) {
				t.Fatalf("notification %d missing snmpTrapOID: %v", i, got.PDU.Varbinds)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("notification %d not received", i)
		}
	}

	// The inform must have been acknowledged.
	select {
	case pkt := <-pc.outbound:
		ack, err := snmp.DecodeMessage(pkt.data, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ack.PDU.Type != snmp.PDUResponse || ack.PDU.RequestID != 101 {
			t.Fatalf("unexpected inform ack: %+v", ack.PDU)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inform was not acknowledged")
	}
}
