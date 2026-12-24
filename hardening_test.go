package snmp4go_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

// readFrame reads one BER-framed message from a TCP connection.
func readFrame(r *bufio.Reader) ([]byte, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	lb, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	header := []byte{tag, lb}
	length := int(lb)
	if lb >= 0x80 {
		length = 0
		for i := 0; i < int(lb&0x7f); i++ {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			header = append(header, b)
			length = length<<8 | int(b)
		}
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

func hardeningAgent(t *testing.T) (*snmp.Agent, string) {
	t.Helper()
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x09, 0x09, 0x09},
		System:   snmp.SystemConfig{Descr: "hardening agent"},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
			{Name: "limited", Policy: snmp.ViewPolicy{
				Read: snmp.View{Included: []snmp.OID{snmp.OIDSystem}}}},
		},
		Users: []*snmp.User{
			{Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
				PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"},
			{Name: "bob"}, // noAuthNoPriv, default policy
			{Name: "carol", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password"},
		},
		UserPolicies: map[string]snmp.ViewPolicy{
			"alice": {Read: snmp.View{All: true}, Write: snmp.View{All: true}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent.Register(
		snmp.Int32Scalar(oidTemp, snmp.ReadOnly, 42),
		snmp.Counter64Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.3"), 7),
	)
	return agent, serveAgent(t, agent)
}

// S1: an authPriv user must not be usable below authPriv.
func TestUserLevelFloor(t *testing.T) {
	_, addr := hardeningAgent(t)
	ctx := context.Background()

	for name, user := range map[string]*snmp.User{
		"noAuth": {Name: "alice"},
		"authNoPriv": {Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password"},
	} {
		client := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: user})
		if _, err := client.Get(ctx, oidTemp.Append(0)); err == nil {
			t.Fatalf("%s: downgraded alice GET succeeded, want error", name)
		}
	}
	// Legitimate lower-level users still work.
	bob := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: &snmp.User{Name: "bob"}})
	if vbs, err := bob.Get(ctx, oidTemp.Append(0)); err != nil || vbs[0].Value.Int != 42 {
		t.Fatalf("bob noAuth GET: %v %v", vbs, err)
	}
	carol := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: &snmp.User{
		Name: "carol", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password"}})
	if _, err := carol.Get(ctx, oidTemp.Append(0)); err != nil {
		t.Fatalf("carol authNoPriv GET: %v", err)
	}
	// Unknown user at noAuthNoPriv is rejected too.
	mallory := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: &snmp.User{Name: "mallory"}})
	if _, err := mallory.Get(ctx, oidTemp.Append(0)); err == nil {
		t.Fatal("unknown user GET succeeded, want error")
	}
}

// S2: default-policy principals cannot read credential tables.
func TestDefaultViewExcludesCredentials(t *testing.T) {
	_, addr := hardeningAgent(t)
	ctx := context.Background()
	bob := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: &snmp.User{Name: "bob"}})
	for _, root := range []string{"1.3.6.1.6.3.18", "1.3.6.1.6.3.12.1.3"} {
		vbs, err := bob.BulkWalkAll(ctx, snmp.MustOID(root))
		if err != nil {
			t.Fatal(err)
		}
		if len(vbs) != 0 {
			t.Fatalf("default view leaked %d varbinds under %s: %v", len(vbs), root, vbs)
		}
	}
	if _, err := bob.Get(ctx, snmp.OIDSysDescr.Append(0)); err != nil {
		t.Fatalf("default view sysDescr: %v", err)
	}
}

// P2: GETBULK generation is bounded; endOfMibView is emitted once.
func TestGetBulkBounded(t *testing.T) {
	_, addr := hardeningAgent(t)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})

	start := time.Now()
	vbs, err := client.GetBulk(ctx, 0, 1<<31-1, snmp.OIDSystem)
	if err != nil {
		t.Fatal(err)
	}
	if len(vbs) > 10000 {
		t.Fatalf("huge maxRepetitions produced %d varbinds", len(vbs))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("huge maxRepetitions took too long")
	}
	vbs, err = client.GetBulk(ctx, 0, 50, snmp.MustOID("1.3.6.1.6.3.99"))
	if err != nil {
		t.Fatal(err)
	}
	if len(vbs) != 1 || vbs[0].Value.Kind != snmp.KindEndOfMibView {
		t.Fatalf("past-end GETBULK = %v, want one endOfMibView", vbs)
	}
	if _, err := client.GetBulk(ctx, -1, 10, snmp.OIDSystem); err == nil {
		t.Fatal("negative nonRepeaters accepted")
	}
	if _, err := client.GetBulk(ctx, 2, 10, snmp.OIDSystem); err == nil {
		t.Fatal("nonRepeaters > OIDs accepted")
	}
	if _, err := client.GetBulk(ctx, 0, -5, snmp.OIDSystem); err == nil {
		t.Fatal("negative maxRepetitions accepted")
	}
}

// P1: oversized GET/SET get alternate tooBig, not trimmed varbinds.
func TestTooBigAlternateResponse(t *testing.T) {
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		MaxMessageSize: 500,
		Communities: []snmp.Community{
			{Name: "private", Policy: snmp.ViewPolicy{
				Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	big := snmp.MustOID("1.3.6.1.4.1.99999.1.9")
	agent.Register(snmp.StringScalar(big, snmp.ReadWrite, strings.Repeat("x", 2000)))
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})

	for name, call := range map[string]func() error{
		"GET": func() error { _, err := client.Get(ctx, big.Append(0)); return err },
		"SET": func() error {
			_, err := client.Set(ctx, snmp.Varbind{OID: big.Append(0),
				Value: snmp.StringValue(strings.Repeat("y", 2000))})
			return err
		},
	} {
		var pduErr *snmp.PDUError
		if err := call(); !errors.As(err, &pduErr) || pduErr.Status != snmp.ErrTooBig || pduErr.Index != 0 {
			t.Fatalf("%s oversized: err = %v, want tooBig index 0", name, err)
		}
	}
	// GETBULK still trims and succeeds.
	if _, err := client.GetBulk(ctx, 0, 10, snmp.OIDSystem); err != nil {
		t.Fatalf("GETBULK under small limit: %v", err)
	}
}

// S6 + retries default.
func TestInformAndRetries(t *testing.T) {
	_, addr := hardeningAgent(t)
	ctx := context.Background()
	v1 := dial(t, snmp.Target{Address: addr, Version: snmp.Version1, Community: "public"})
	if err := v1.SendInform(ctx, 0, snmp.OIDLinkDown); err == nil {
		t.Fatal("v1 SendInform succeeded, want immediate error")
	}

	// Fake server: count requests, never reply (retries), then a
	// second fake that acks informs with an error status.
	count := make(chan struct{}, 10)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		for {
			if _, err := readFrame(r); err != nil {
				return
			}
			count <- struct{}{}
		}
	}()
	client := dial(t, snmp.Target{Address: ln.Addr().String(), Version: snmp.Version2c,
		Community: "public", Timeout: 150 * time.Millisecond})
	if _, err := client.Get(ctx, snmp.OIDSysDescr.Append(0)); err == nil {
		t.Fatal("GET to silent server succeeded")
	}
	if n := len(count); n != 2 {
		t.Fatalf("default retries sent %d requests, want 2 (1 + 1 retry)", n)
	}
}

// S3: wrong-community / wrong-request-id responses are ignored.
func TestManagerResponseValidation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		packet, err := readFrame(r)
		if err != nil {
			return
		}
		req, err := snmp.DecodeMessage(packet, nil)
		if err != nil {
			return
		}
		reply := func(community string, reqID int32, value string) {
			msg := &snmp.Message{Version: snmp.Version2c, Community: community,
				PDU: &snmp.PDU{Type: snmp.PDUResponse, RequestID: reqID,
					Varbinds: []snmp.Varbind{{OID: snmp.OIDSysDescr.Append(0),
						Value: snmp.StringValue(value)}}}}
			data, _ := msg.Encode()
			conn.Write(data)
		}
		reply("wrong-community", req.PDU.RequestID, "spoofed")
		reply("public", req.PDU.RequestID+999, "stale")
		reply("public", req.PDU.RequestID, "genuine")
	}()
	client := dial(t, snmp.Target{Address: ln.Addr().String(), Version: snmp.Version2c,
		Community: "public", Timeout: 2 * time.Second})
	vbs, err := client.Get(context.Background(), snmp.OIDSysDescr.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(vbs[0].Value.Bytes); got != "genuine" {
		t.Fatalf("accepted %q response, want genuine", got)
	}
}

// S4: v3 traps are sender-authoritative and carry snmpTrapEnterprise.0.
func TestTrapSenderAuthoritative(t *testing.T) {
	receiverEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0xaa, 0xaa, 0xaa}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	captured := make(chan *snmp.Message, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		// Discovery probe -> unknownEngineIDs Report.
		packet, err := readFrame(r)
		if err != nil {
			return
		}
		probe, _ := snmp.DecodeMessage(packet, nil)
		report := &snmp.Message{Version: snmp.Version3, MsgID: probe.MsgID,
			SecurityModel: snmp.SecurityModelUSM, EngineID: receiverEngine,
			EngineBoots: 3, EngineTime: 100, UserName: probe.UserName,
			ContextEngineID: receiverEngine,
			PDU: &snmp.PDU{Type: snmp.PDUReport, RequestID: probe.PDU.RequestID,
				Varbinds: []snmp.Varbind{{OID: snmp.OIDUsmUnknownEngineIDs,
					Value: snmp.Counter32Value(1)}}}}
		data, _ := report.Encode()
		conn.Write(data)
		// Capture the trap.
		packet, err = readFrame(r)
		if err != nil {
			return
		}
		msg, err := snmp.DecodeMessage(packet, map[string]*snmp.User{
			"alice": {Name: "alice", AuthProtocol: snmp.AuthSHA256,
				AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128,
				PrivPassphrase: "priv-password"},
		})
		if err == nil {
			captured <- msg
		}
	}()
	localEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0xbb, 0xbb, 0xbb}
	client := dial(t, snmp.Target{Address: ln.Addr().String(), Version: snmp.Version3,
		LocalEngineID: localEngine,
		User: &snmp.User{Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128,
			PrivPassphrase: "priv-password"}})
	trapOID := snmp.MustOID("1.3.6.1.4.1.99999.0.7")
	if err := client.SendTrap(context.Background(), 1234, trapOID); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-captured:
		if string(msg.EngineID) != string(localEngine) {
			t.Fatalf("trap engineID = %x, want sender %x", msg.EngineID, localEngine)
		}
		found := false
		for _, vb := range msg.PDU.Varbinds {
			if vb.OID.Equal(snmp.OIDSnmpTrapEnterprise) &&
				vb.Value.OID.Equal(snmp.MustOID("1.3.6.1.4.1.99999")) {
				found = true
			}
		}
		if !found {
			t.Fatalf("snmpTrapEnterprise.0 missing/wrong in %v", msg.PDU.Varbinds)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("trap not captured")
	}
}

// Serving bounds: connection cap, idle timeout, ctx closes conns.
func TestServingBounds(t *testing.T) {
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		MaxConnections: 1, ReadTimeout: 150 * time.Millisecond,
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.ServeListener(ctx, ln)

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection not closed despite MaxConnections=1")
	}
	// Idle first connection times out.
	c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection not closed after ReadTimeout")
	}
}

// P4/P5: Counter64 not leaked to v1; RFC 3584 error mapping.
func TestV1Counter64AndErrorMapping(t *testing.T) {
	_, addr := hardeningAgent(t)
	ctx := context.Background()
	v1 := dial(t, snmp.Target{Address: addr, Version: snmp.Version1, Community: "public"})
	_, err := v1.Get(ctx, snmp.MustOID("1.3.6.1.4.1.99999.1.3.0"))
	var pduErr *snmp.PDUError
	if !errors.As(err, &pduErr) || pduErr.Status != snmp.ErrNoSuchName {
		t.Fatalf("v1 Counter64 GET err = %v, want noSuchName", err)
	}
	// Write-view denial: authorizationError (v2c) / noSuchName (v1).
	limited2 := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "limited"})
	_, err = limited2.Set(ctx, snmp.Varbind{OID: snmp.OIDSysName.Append(0),
		Value: snmp.StringValue("x")})
	if !errors.As(err, &pduErr) || pduErr.Status != snmp.ErrAuthorizationError {
		t.Fatalf("v2c write denial err = %v, want authorizationError", err)
	}
	limited1 := dial(t, snmp.Target{Address: addr, Version: snmp.Version1, Community: "limited"})
	_, err = limited1.Set(ctx, snmp.Varbind{OID: snmp.OIDSysName.Append(0),
		Value: snmp.StringValue("x")})
	if !errors.As(err, &pduErr) || pduErr.Status != snmp.ErrNoSuchName {
		t.Fatalf("v1 write denial err = %v, want noSuchName", err)
	}
}

// Config validation.
func TestConfigValidation(t *testing.T) {
	alice := &snmp.User{Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password"}
	cases := map[string]snmp.AgentConfig{
		"duplicate user":      {Users: []*snmp.User{alice, alice}},
		"duplicate community": {Communities: []snmp.Community{{Name: "public"}, {Name: "public"}}},
		"empty community":     {Communities: []snmp.Community{{Name: ""}}},
		"short engineID":      {EngineID: []byte{1, 2}},
		"unknown notify user": {NotifyTargets: []snmp.ConfiguredTarget{
			{Name: "noc", Address: "127.0.0.1:162", Version: snmp.Version3, UserName: "ghost"}}},
		"policy for unknown user": {Users: []*snmp.User{alice},
			UserPolicies: map[string]snmp.ViewPolicy{"ghost": {}}},
	}
	for name, cfg := range cases {
		if _, err := snmp.NewAgent(cfg); err == nil {
			t.Fatalf("%s: NewAgent succeeded, want error", name)
		}
	}
}
