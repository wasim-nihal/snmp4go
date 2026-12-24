package snmp4go_test

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

// Error paths and robustness: bad community/user/passphrases,
// malformed packets, and small msgMaxSize trimming.
func TestE2EErrorsAndRobustness(t *testing.T) {
	agent, _, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()

	// Unknown community: agent drops silently, manager times out.
	bad := dial(t, snmp.Target{
		Address: addr, Version: snmp.Version2c, Community: "wrong",
		Timeout: 250 * time.Millisecond, Retries: 0,
	})
	if _, err := bad.Get(ctx, oidTemp.Append(0)); err == nil {
		t.Fatal("GET with unknown community succeeded")
	}

	// Unknown USM user.
	ghost := &snmp.User{Name: "ghost", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password"}
	ghostClient, err := snmp.Dial(ctx, snmp.Target{
		Network: "tcp", Address: addr, Version: snmp.Version3, User: ghost,
		Timeout: 500 * time.Millisecond,
	})
	if err == nil {
		defer ghostClient.Close()
		if _, err := ghostClient.Get(ctx, oidTemp.Append(0)); err == nil {
			t.Fatal("GET as unknown user succeeded")
		}
	}

	// Wrong privacy passphrase (auth correct): must not succeed.
	badPriv := alice()
	badPriv.PrivPassphrase = "wrong-priv-pass"
	badPrivClient, err := snmp.Dial(ctx, snmp.Target{
		Network: "tcp", Address: addr, Version: snmp.Version3, User: badPriv,
		Timeout: 500 * time.Millisecond,
	})
	if err == nil {
		defer badPrivClient.Close()
		if _, err := badPrivClient.Get(ctx, oidTemp.Append(0)); err == nil {
			t.Fatal("GET with wrong priv passphrase succeeded")
		}
	}

	// Malformed bytes on a TCP connection must not kill the agent.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte{0x30, 0x03, 0x02, 0x01, 0x63}) // nonsense version
	conn.Write([]byte("not ber at all........"))
	conn.Close()

	good := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})
	vbs, err := good.Get(ctx, oidTemp.Append(0))
	if err != nil || vbs[0].Value.Int != 42 {
		t.Fatalf("agent did not survive malformed input: %v, %v", vbs, err)
	}
}

// A tiny MaxMessageSize forces GETBULK response trimming; the walk
// must still complete by making progress in smaller steps.
func TestE2ESmallMessageSize(t *testing.T) {
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		MaxMessageSize: 220,
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveAgent(t, agent)
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})
	all, err := client.BulkWalkAll(context.Background(), snmp.OIDSystem)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 32 {
		t.Fatalf("walk with small messages returned %d varbinds, want 32: %v", len(all), all)
	}
}

// Discovery and Report behaviour at the message level.
func TestE2EDiscoveryReports(t *testing.T) {
	agent, _, _ := testAgent(t)
	ctx := context.Background()

	discovery := &snmp.Message{
		Version: snmp.Version3, MsgID: 1, Reportable: true,
		SecurityModel: snmp.SecurityModelUSM, UserName: "alice",
		PDU: &snmp.PDU{Type: snmp.PDUGetRequest, RequestID: 1,
			Varbinds: []snmp.Varbind{{OID: snmp.OIDSysUpTime.Append(0), Value: snmp.NullValue()}}},
	}
	resp := agent.ProcessMessage(ctx, discovery, nil)
	if resp == nil || !resp.IsReportFor(snmp.OIDUsmUnknownEngineIDs) {
		t.Fatalf("discovery response = %+v", resp)
	}
	if len(resp.EngineID) == 0 || resp.EngineBoots < 1 {
		t.Fatalf("report missing engine state: %+v", resp)
	}

	// Authenticated but stale boots/time -> notInTimeWindows report.
	stale := &snmp.Message{
		Version: snmp.Version3, MsgID: 2, Reportable: true,
		SecurityModel: snmp.SecurityModelUSM, UserName: "alice",
		EngineID: agent.EngineID(), EngineBoots: 99, EngineTime: 0,
		Level: snmp.AuthPriv,
		PDU:   &snmp.PDU{Type: snmp.PDUGetRequest, RequestID: 2},
	}
	resp = agent.ProcessMessage(ctx, stale, nil)
	if resp == nil || !resp.IsReportFor(snmp.OIDUsmNotInTimeWindows) {
		t.Fatalf("stale response = %+v", resp)
	}
}

// Concurrency: many managers polling and setting at once.
func TestE2EConcurrency(t *testing.T) {
	agent, mode, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			client, err := snmp.Dial(ctx, snmp.Target{
				Network: "tcp", Address: addr, Version: snmp.Version2c,
				Community: "private", Timeout: 5 * time.Second,
			})
			if err != nil {
				errs <- err
				return
			}
			defer client.Close()
			for i := 0; i < 10; i++ {
				if _, err := client.Get(ctx, oidTemp.Append(0)); err != nil {
					errs <- err
					return
				}
				if _, err := client.Set(ctx, snmp.Varbind{
					oidMode.Append(0), snmp.Integer32Value(int32((w + i) % 3)),
				}); err != nil {
					errs <- err
					return
				}
				if _, err := client.WalkAll(ctx, snmp.OIDSystem); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if mode.Value() < 0 || mode.Value() > 2 {
		t.Fatalf("mode out of range after concurrent SETs: %d", mode.Value())
	}
}

// A virtual table with 2,000 computed rows, plus large/extreme values.
func TestE2EVirtualTableAndExtremeValues(t *testing.T) {
	base := snmp.MustOID("1.3.6.1.4.1.99999.5")
	const rows = 2000
	virtual := &snmp.VirtualObject{
		Base: base,
		GetFunc: func(_ context.Context, oid snmp.OID) (snmp.Varbind, error) {
			if !oid.HasPrefix(base) || len(oid) != len(base)+1 {
				return snmp.Varbind{}, snmp.ErrNoSuchInstance
			}
			n := oid[len(base)]
			if n < 1 || n > rows {
				return snmp.Varbind{}, snmp.ErrNoSuchInstance
			}
			return snmp.Varbind{OID: oid, Value: snmp.Counter64Value(uint64(n) * 1000)}, nil
		},
		NextFunc: func(_ context.Context, oid snmp.OID) (snmp.Varbind, error) {
			next := uint32(1)
			if oid.HasPrefix(base) && len(oid) > len(base) {
				next = oid[len(base)] + 1
			}
			if next > rows {
				return snmp.Varbind{}, snmp.ErrEndOfMibView
			}
			inst := base.Append(next)
			return snmp.Varbind{OID: inst, Value: snmp.Counter64Value(uint64(next) * 1000)}, nil
		},
	}

	bigString := make([]byte, 10000)
	for i := range bigString {
		bigString[i] = byte('a' + i%26)
	}
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent.Register(
		virtual,
		snmp.OctetStringScalar(snmp.MustOID("1.3.6.1.4.1.99999.6.1"), snmp.ReadOnly, bigString),
		snmp.Counter64Scalar(snmp.MustOID("1.3.6.1.4.1.99999.6.2"), ^uint64(0)),
		snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.6.3"), snmp.ReadOnly, -2147483648),
	)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})

	all, err := client.BulkWalkAll(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != rows {
		t.Fatalf("virtual walk returned %d rows, want %d", len(all), rows)
	}
	if all[rows-1].Value.Uint != rows*1000 {
		t.Fatalf("last virtual row = %v", all[rows-1])
	}

	vbs, err := client.Get(ctx,
		snmp.MustOID("1.3.6.1.4.1.99999.6.1.0"),
		snmp.MustOID("1.3.6.1.4.1.99999.6.2.0"),
		snmp.MustOID("1.3.6.1.4.1.99999.6.3.0"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(vbs[0].Value.Bytes) != 10000 {
		t.Fatalf("big octet string truncated: %d bytes", len(vbs[0].Value.Bytes))
	}
	if vbs[1].Value.Uint != ^uint64(0) || vbs[2].Value.Int != -2147483648 {
		t.Fatalf("extreme values wrong: %v", vbs)
	}
	fmt.Println("virtual table + extremes ok")
}
