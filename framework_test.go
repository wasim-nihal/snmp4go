package snmp4go_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
)

func idxStr(s string) snmp.OID {
	oid := snmp.OID{uint32(len(s))}
	for i := 0; i < len(s); i++ {
		oid = append(oid, uint32(s[i]))
	}
	return oid
}

func idxBytes(b []byte) snmp.OID {
	oid := snmp.OID{uint32(len(b))}
	for _, c := range b {
		oid = append(oid, uint32(c))
	}
	return oid
}

func TestFrameworkMIBsReadable(t *testing.T) {
	agent, _, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})

	get := func(oid string) snmp.Value {
		vbs, err := client.Get(ctx, snmp.MustOID(oid))
		if err != nil {
			t.Fatalf("GET %s: %v", oid, err)
		}
		return vbs[0].Value
	}
	// SNMP-FRAMEWORK-MIB
	if v := get("1.3.6.1.6.3.10.2.1.1.0"); len(v.Bytes) == 0 {
		t.Fatal("snmpEngineID empty")
	}
	if v := get("1.3.6.1.6.3.10.2.1.2.0"); v.Int < 1 {
		t.Fatalf("snmpEngineBoots = %v", v)
	}
	if v := get("1.3.6.1.6.3.10.2.1.4.0"); v.Int != 65507 {
		t.Fatalf("snmpEngineMaxMessageSize = %v", v)
	}
	// sysORTable advertises the framework MIBs.
	orWalk, err := client.WalkAll(ctx, snmp.MustOID("1.3.6.1.2.1.1.9"))
	if err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, vb := range orWalk {
		joined += string(vb.Value.Bytes) + " "
	}
	for _, name := range []string{"SNMP-FRAMEWORK-MIB", "SNMP-USER-BASED-SM-MIB",
		"SNMP-VIEW-BASED-ACM-MIB", "SNMP-TARGET-MIB", "SNMP-COMMUNITY-MIB"} {
		if !strings.Contains(joined, name) {
			t.Fatalf("sysORTable missing %s: %s", name, joined)
		}
	}
	// snmp group counters move.
	before := get("1.3.6.1.2.1.11.1.0").Uint
	get("1.3.6.1.2.1.1.1.0")
	if after := get("1.3.6.1.2.1.11.1.0").Uint; after <= before {
		t.Fatalf("snmpInPkts did not increase: %d -> %d", before, after)
	}
	if v := get("1.3.6.1.2.1.11.14.0"); v.Uint == 0 {
		t.Fatal("snmpInGetRequests is zero")
	}
	// MPD + USM stats exist.
	get("1.3.6.1.6.3.11.2.1.1.0")
	get("1.3.6.1.6.3.15.1.1.3.0")

	// usmUserTable contains alice with SHA-256 / AES-128 protocols.
	users, err := client.WalkAll(ctx, snmp.MustOID("1.3.6.1.6.3.15.1.2.2"))
	if err != nil || len(users) == 0 {
		t.Fatalf("usmUserTable walk = %v, %v", users, err)
	}
	foundAuth, foundPriv := false, false
	for _, vb := range users {
		if vb.Value.OID.String() == "1.3.6.1.6.3.10.1.1.5" {
			foundAuth = true
		}
		if vb.Value.OID.String() == "1.3.6.1.6.3.10.1.2.4" {
			foundPriv = true
		}
	}
	if !foundAuth || !foundPriv {
		t.Fatalf("alice protocols not in usmUserTable: %v", users)
	}

	// VACM tables reflect programmatic policy.
	for _, table := range []string{
		"1.3.6.1.6.3.16.1.1",   // vacmContextTable
		"1.3.6.1.6.3.16.1.2",   // vacmSecurityToGroupTable
		"1.3.6.1.6.3.16.1.4",   // vacmAccessTable
		"1.3.6.1.6.3.16.1.5.2", // vacmViewTreeFamilyTable
		"1.3.6.1.6.3.18.1.1",   // snmpCommunityTable
	} {
		rows, err := client.WalkAll(ctx, snmp.MustOID(table))
		if err != nil || len(rows) == 0 {
			t.Fatalf("walk %s = %d rows, %v", table, len(rows), err)
		}
	}

	// TestAndIncr spin lock.
	lockOID := snmp.MustOID("1.3.6.1.6.3.15.1.2.1.0")
	current := get(lockOID.String()).Int
	if _, err := client.Set(ctx, snmp.Varbind{lockOID, snmp.Integer32Value(current)}); err != nil {
		t.Fatalf("spin lock SET: %v", err)
	}
	if v := get(lockOID.String()); v.Int != current+1 {
		t.Fatalf("spin lock = %d, want %d", v.Int, current+1)
	}
	if _, err := client.Set(ctx, snmp.Varbind{lockOID, snmp.Integer32Value(current)}); err == nil {
		t.Fatal("stale spin lock SET succeeded")
	}
}

func TestFrameworkDynamicUserAndCommunity(t *testing.T) {
	agent, _, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	admin := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: alice()})
	engineID := admin.EngineID()

	usmEntry := snmp.MustOID("1.3.6.1.6.3.15.1.2.2.1")
	userIndex := func(name string) snmp.OID {
		return append(idxBytes(engineID), idxStr(name)...)
	}
	bobStatus := append(usmEntry.Append(13), userIndex("bob")...)
	aliceRow := append(usmEntry.Append(3), userIndex("alice")...)
	bobClone := append(usmEntry.Append(4), userIndex("bob")...)

	// RFC cloning procedure: createAndWait + cloneFrom in one SET.
	if _, err := admin.Set(ctx,
		snmp.Varbind{bobStatus, snmp.Integer32Value(snmp.RowStatusCreateAndWait)},
		snmp.Varbind{bobClone, snmp.OIDValue(aliceRow)},
	); err != nil {
		t.Fatalf("clone user: %v", err)
	}
	bob := alice()
	bob.Name = "bob"
	bobClient := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: bob})
	vbs, err := bobClient.Get(ctx, oidTemp.Append(0))
	if err != nil || vbs[0].Value.Int != 42 {
		t.Fatalf("cloned user GET = %v, %v", vbs, err)
	}
	// Destroy bob; he can no longer authenticate.
	if _, err := admin.Set(ctx, snmp.Varbind{bobStatus, snmp.Integer32Value(snmp.RowStatusDestroy)}); err != nil {
		t.Fatal(err)
	}
	bobClient2, err := snmp.Dial(ctx, snmp.Target{
		Network: "tcp", Address: addr, Version: snmp.Version3, User: bob,
		Timeout: 500 * time.Millisecond,
	})
	if err == nil {
		defer bobClient2.Close()
		if _, err := bobClient2.Get(ctx, oidTemp.Append(0)); err == nil {
			t.Fatal("destroyed user can still GET")
		}
	}

	// Create a community over SNMP, mapped to public's security name.
	commEntry := snmp.MustOID("1.3.6.1.6.3.18.1.1.1")
	row := idxStr("newrow")
	if _, err := admin.Set(ctx,
		snmp.Varbind{append(commEntry.Append(2), row...), snmp.StringValue("newcomm")},
		snmp.Varbind{append(commEntry.Append(3), row...), snmp.StringValue("public")},
		snmp.Varbind{append(commEntry.Append(8), row...), snmp.Integer32Value(snmp.RowStatusCreateAndGo)},
	); err != nil {
		t.Fatalf("create community: %v", err)
	}
	newClient := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "newcomm"})
	vbs, err = newClient.Get(ctx, oidTemp.Append(0))
	if err != nil || vbs[0].Value.Int != 42 {
		t.Fatalf("dynamic community GET = %v, %v", vbs, err)
	}
}

func TestFrameworkVacmRemoteConfig(t *testing.T) {
	agent, _, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	admin := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})

	// View "limited-view" containing only the system group.
	viewEntry := snmp.MustOID("1.3.6.1.6.3.16.1.5.2.1")
	viewIndex := append(idxStr("limited-view"), snmp.OIDSystem...)
	if _, err := admin.Set(ctx,
		snmp.Varbind{append(viewEntry.Append(4), viewIndex...), snmp.Integer32Value(1)},
		snmp.Varbind{append(viewEntry.Append(6), viewIndex...), snmp.Integer32Value(snmp.RowStatusCreateAndGo)},
	); err != nil {
		t.Fatalf("create view: %v", err)
	}
	// Map security name "limited2" (model 2) to group "limited-group".
	groupEntry := snmp.MustOID("1.3.6.1.6.3.16.1.2.1")
	groupIndex := append(snmp.OID{2}, idxStr("limited2")...)
	if _, err := admin.Set(ctx,
		snmp.Varbind{append(groupEntry.Append(3), groupIndex...), snmp.StringValue("limited-group")},
	); err != nil {
		t.Fatalf("create group mapping: %v", err)
	}
	// Access entry: limited-group, any context, model 2, noAuth.
	accessEntry := snmp.MustOID("1.3.6.1.6.3.16.1.4.1")
	accessIndex := idxStr("limited-group")
	accessIndex = append(accessIndex, idxStr("")...)
	accessIndex = append(accessIndex, 2, 1)
	if _, err := admin.Set(ctx,
		snmp.Varbind{append(accessEntry.Append(4), accessIndex...), snmp.Integer32Value(2)},
		snmp.Varbind{append(accessEntry.Append(5), accessIndex...), snmp.StringValue("limited-view")},
	); err != nil {
		t.Fatalf("create access entry: %v", err)
	}
	// Community limited2 with that security name.
	commEntry := snmp.MustOID("1.3.6.1.6.3.18.1.1.1")
	row := idxStr("limited-row")
	if _, err := admin.Set(ctx,
		snmp.Varbind{append(commEntry.Append(2), row...), snmp.StringValue("limited2")},
		snmp.Varbind{append(commEntry.Append(3), row...), snmp.StringValue("limited2")},
	); err != nil {
		t.Fatalf("create community: %v", err)
	}

	limited := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "limited2"})
	vbs, err := limited.Get(ctx, snmp.OIDSysDescr.Append(0))
	if err != nil || vbs[0].Value.Kind != snmp.KindOctetString {
		t.Fatalf("limited sysDescr = %v, %v", vbs, err)
	}
	vbs, err = limited.Get(ctx, oidTemp.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindNoSuchObject {
		t.Fatalf("limited view leaked enterprise MIB: %v", vbs)
	}
}

func TestFrameworkNotifyConfigured(t *testing.T) {
	// TCP capture server acting as notification receiver.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	captured := make(chan *snmp.Message, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 65535)
				conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				msg, err := snmp.DecodeMessage(buf[:n], nil)
				if err != nil {
					return
				}
				captured <- msg
				if msg.PDU.Type == snmp.PDUInformRequest {
					resp := &snmp.Message{
						Version: msg.Version, Community: msg.Community,
						PDU: &snmp.PDU{Type: snmp.PDUResponse, RequestID: msg.PDU.RequestID, Varbinds: msg.PDU.Varbinds},
					}
					data, _ := resp.Encode()
					conn.Write(data)
				}
			}(conn)
		}
	}()

	agent, err := snmp.NewAgent(snmp.AgentConfig{
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
		},
		NotifyTargets: []snmp.ConfiguredTarget{{
			Name: "nms", Network: "tcp", Address: ln.Addr().String(),
			Version: snmp.Version2c, Community: "public", Inform: true,
			Timeout: 2 * time.Second,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveAgent(t, agent)
	ctx := context.Background()

	// Target tables show the configured target.
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})
	for _, table := range []string{"1.3.6.1.6.3.12.1.2", "1.3.6.1.6.3.12.1.3", "1.3.6.1.6.3.13.1.1"} {
		rows, err := client.WalkAll(ctx, snmp.MustOID(table))
		if err != nil || len(rows) == 0 {
			t.Fatalf("walk %s = %d, %v", table, len(rows), err)
		}
	}

	if err := agent.NotifyConfigured(ctx, snmp.OIDLinkDown); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-captured:
		if msg.PDU.Type != snmp.PDUInformRequest {
			t.Fatalf("captured PDU type %v", msg.PDU.Type)
		}
		found := false
		for _, vb := range msg.PDU.Varbinds {
			if vb.OID.Equal(snmp.OIDSnmpTrapOID) && vb.Value.OID.Equal(snmp.OIDLinkDown) {
				found = true
			}
		}
		if !found {
			t.Fatalf("inform missing linkDown trap OID: %v", msg.PDU.Varbinds)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no notification captured")
	}
}

func TestFrameworkDisabled(t *testing.T) {
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		DisableFrameworkMIBs: true,
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveAgent(t, agent)
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "public"})
	vbs, err := client.Get(context.Background(), snmp.MustOID("1.3.6.1.6.3.10.2.1.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindNoSuchObject {
		t.Fatalf("framework MIB present despite disable: %v", vbs)
	}
}
