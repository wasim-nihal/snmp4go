package snmp4go_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	snmp "github.com/wasim-nihal/snmp4go"
)

// GETBULK non-repeaters/max-repetitions layout, exact walk order,
// and SET error statuses.
func TestE2EOperations(t *testing.T) {
	agent, _, table := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})

	// 1 non-repeater + 2 repeaters x 2 rounds = 5 varbinds, in
	// RFC 3416 order: non-repeater first, then round by round.
	vbs, err := client.GetBulk(ctx, 1, 2,
		snmp.OIDSysDescr, table.ColumnOID(2), table.ColumnOID(3))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"1.3.6.1.2.1.1.1.0",         // sysDescr.0
		"1.3.6.1.4.1.99999.2.1.2.1", // descr.1
		"1.3.6.1.4.1.99999.2.1.3.1", // speed.1
		"1.3.6.1.4.1.99999.2.1.2.2", // descr.2
		"1.3.6.1.4.1.99999.2.1.3.2", // speed.2
	}
	if len(vbs) != len(want) {
		t.Fatalf("GETBULK returned %d varbinds: %v", len(vbs), vbs)
	}
	for i, w := range want {
		if vbs[i].OID.String() != w {
			t.Fatalf("GETBULK[%d] = %s, want %s (all: %v)", i, vbs[i].OID, w, vbs)
		}
	}

	// Golden walk of the custom MIB: scalars, then table column-major.
	all, err := client.WalkAll(ctx, snmp.MustOID("1.3.6.1.4.1.99999"))
	if err != nil {
		t.Fatal(err)
	}
	wantWalk := []string{
		"1.3.6.1.4.1.99999.1.1.0", "1.3.6.1.4.1.99999.1.2.0",
		"1.3.6.1.4.1.99999.2.1.2.1", "1.3.6.1.4.1.99999.2.1.2.2",
		"1.3.6.1.4.1.99999.2.1.3.1", "1.3.6.1.4.1.99999.2.1.3.2",
		"1.3.6.1.4.1.99999.2.1.4.1", "1.3.6.1.4.1.99999.2.1.4.2",
		"1.3.6.1.4.1.99999.2.1.5.1", "1.3.6.1.4.1.99999.2.1.5.2",
	}
	if len(all) != len(wantWalk) {
		t.Fatalf("walk = %v", all)
	}
	for i, w := range wantWalk {
		if all[i].OID.String() != w {
			t.Fatalf("walk[%d] = %s, want %s", i, all[i].OID, w)
		}
	}

	// GETNEXT past the custom MIB lands in the framework MIBs;
	// past the last framework object is endOfMibView.
	vbs, err = client.GetNext(ctx, snmp.MustOID("1.3.6.1.4.1.99999.2.1.5.2"))
	if err != nil || vbs[0].OID.String() != "1.3.6.1.6.3.10.2.1.1.0" {
		t.Fatalf("GETNEXT into framework MIB = %v, %v", vbs, err)
	}
	vbs, err = client.GetNext(ctx, snmp.MustOID("1.3.6.1.6.3.18.1.4.0"))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindEndOfMibView {
		t.Fatalf("GETNEXT at end = %v", vbs)
	}

	// SET error statuses: wrong type, read-only, no creation.
	cases := []struct {
		vb   snmp.Varbind
		want snmp.ErrorStatus
	}{
		{snmp.Varbind{oidMode.Append(0), snmp.StringValue("x")}, snmp.ErrWrongType},
		{snmp.Varbind{oidTemp.Append(0), snmp.Integer32Value(1)}, snmp.ErrNotWritable},
		{snmp.Varbind{snmp.MustOID("1.3.6.1.4.1.99999.9.9.0"), snmp.Integer32Value(1)}, snmp.ErrNoCreation},
		{snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(99)}, snmp.ErrWrongValue},
	}
	for _, tc := range cases {
		_, err := client.Set(ctx, tc.vb)
		var pduErr *snmp.PDUError
		if !errors.As(err, &pduErr) || pduErr.Status != tc.want {
			t.Errorf("SET %s: got %v, want status %s", tc.vb.OID, err, tc.want)
		}
	}

	// Multi-varbind SET across objects, all applied.
	if _, err := client.Set(ctx,
		snmp.Varbind{snmp.OIDSysContact.Append(0), snmp.StringValue("noc@example.com")},
		snmp.Varbind{snmp.OIDSysLocation.Append(0), snmp.StringValue("rack 7")},
		snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(0)},
	); err != nil {
		t.Fatal(err)
	}
	vbs, err = client.Get(ctx, snmp.OIDSysContact.Append(0), snmp.OIDSysLocation.Append(0))
	if err != nil || string(vbs[0].Value.Bytes) != "noc@example.com" ||
		string(vbs[1].Value.Bytes) != "rack 7" {
		t.Fatalf("system SET/GET = %v, %v", vbs, err)
	}
}

// Full RowStatus lifecycle plus a large table walk.
func TestE2ETableLifecycleAndScale(t *testing.T) {
	agent, _, table := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()
	client := dial(t, snmp.Target{Address: addr, Version: snmp.Version2c, Community: "private"})

	status := func(i uint32) snmp.OID { return table.ColumnOID(5).Append(i) }
	descr := func(i uint32) snmp.OID { return table.ColumnOID(2).Append(i) }
	set := func(vbs ...snmp.Varbind) error {
		_, err := client.Set(ctx, vbs...)
		return err
	}

	// createAndWait -> notInService, populate, then active.
	if err := set(snmp.Varbind{status(7), snmp.Integer32Value(snmp.RowStatusCreateAndWait)}); err != nil {
		t.Fatal(err)
	}
	vbs, _ := client.Get(ctx, status(7))
	if vbs[0].Value.Int != snmp.RowStatusNotInService {
		t.Fatalf("after createAndWait status = %v", vbs)
	}
	if err := set(
		snmp.Varbind{descr(7), snmp.StringValue("eth7")},
		snmp.Varbind{status(7), snmp.Integer32Value(snmp.RowStatusActive)},
	); err != nil {
		t.Fatal(err)
	}
	// Duplicate creation and destroying a ghost must fail.
	if err := set(snmp.Varbind{status(7), snmp.Integer32Value(snmp.RowStatusCreateAndGo)}); err == nil {
		t.Fatal("duplicate createAndGo succeeded")
	}
	if err := set(snmp.Varbind{status(99), snmp.Integer32Value(snmp.RowStatusDestroy)}); err == nil {
		t.Fatal("destroy of non-existent row succeeded")
	}
	if err := set(snmp.Varbind{status(7), snmp.Integer32Value(snmp.RowStatusDestroy)}); err != nil {
		t.Fatal(err)
	}

	// Scale: 500 more rows, bulk-walk the table, verify count+order.
	for i := uint32(100); i < 600; i++ {
		table.AddRow(snmp.OID{i}, map[uint32]snmp.Value{
			2: snmp.StringValue(fmt.Sprintf("if%d", i)),
			3: snmp.Gauge32Value(i * 10),
			4: snmp.Integer32Value(1),
			5: snmp.Integer32Value(snmp.RowStatusActive),
		})
	}
	all, err := client.BulkWalkAll(ctx, oidTable)
	if err != nil {
		t.Fatal(err)
	}
	if want := (2 + 500) * 4; len(all) != want {
		t.Fatalf("bulk walk returned %d varbinds, want %d", len(all), want)
	}
	for i := 1; i < len(all); i++ {
		if all[i].OID.Compare(all[i-1].OID) <= 0 {
			t.Fatalf("bulk walk out of order at %d: %s then %s", i, all[i-1].OID, all[i].OID)
		}
	}
}

// Views with exclusions, and SNMPv3 contexts.
func TestE2EViewsAndContexts(t *testing.T) {
	agent, _, _ := testAgent(t)
	// A second context with its own scalar, invisible by default.
	tenantOID := snmp.MustOID("1.3.6.1.4.1.99999.7.1")
	agent.RegisterContext("tenant1",
		snmp.StringScalar(tenantOID, snmp.ReadOnly, "tenant-data"))
	addr := serveAgent(t, agent)
	ctx := context.Background()

	def := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: alice()})
	vbs, err := def.Get(ctx, tenantOID.Append(0))
	if err != nil {
		t.Fatal(err)
	}
	if vbs[0].Value.Kind != snmp.KindNoSuchObject {
		t.Fatalf("tenant object visible in default context: %v", vbs)
	}

	tenant := dial(t, snmp.Target{
		Address: addr, Version: snmp.Version3, User: alice(), ContextName: "tenant1",
	})
	vbs, err = tenant.Get(ctx, tenantOID.Append(0))
	if err != nil || string(vbs[0].Value.Bytes) != "tenant-data" {
		t.Fatalf("tenant GET = %v, %v", vbs, err)
	}

	unknown := dial(t, snmp.Target{
		Address: addr, Version: snmp.Version3, User: alice(), ContextName: "nope",
	})
	if _, err := unknown.Get(ctx, tenantOID.Append(0)); err == nil {
		t.Fatal("GET in unknown context succeeded")
	}
}
