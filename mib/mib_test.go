package mib_test

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	snmp "github.com/wasim-nihal/snmp4go"
	"github.com/wasim-nihal/snmp4go/examples/generated"
	"github.com/wasim-nihal/snmp4go/mib"
)

func loadExample(t *testing.T) (*mib.Registry, *mib.Module) {
	t.Helper()
	mod, err := mib.ParseFile("testdata/EXAMPLE-MIB.mib")
	if err != nil {
		t.Fatal(err)
	}
	return mib.NewRegistry(mod), mod
}

func TestParseExampleMIB(t *testing.T) {
	reg, mod := loadExample(t)
	if mod.Name != "EXAMPLE-MIB" {
		t.Fatalf("module name %q", mod.Name)
	}
	if unresolved := reg.Unresolved(); len(unresolved) > 0 {
		t.Fatalf("unresolved: %v", unresolved)
	}
	cases := map[string]string{
		"exampleMIB":                  "1.3.6.1.4.1.99999",
		"exampleDeviceName":           "1.3.6.1.4.1.99999.1.1",
		"exampleSensorTable":          "1.3.6.1.4.1.99999.1.5",
		"exampleSensorTemperature":    "1.3.6.1.4.1.99999.1.5.1.3",
		"exampleOverheatNotification": "1.3.6.1.4.1.99999.2.1",
	}
	for name, want := range cases {
		oid, ok := reg.OID(name)
		if !ok || oid.String() != want {
			t.Errorf("%s = %v (%v), want %s", name, oid, ok, want)
		}
	}
	if got := len(mod.Scalars()); got != 5 {
		t.Errorf("scalars = %d, want 5", got)
	}
	if got := len(mod.Tables()); got != 1 {
		t.Errorf("tables = %d, want 1", got)
	}
	entry := mod.EntryFor(mod.Tables()[0])
	if entry == nil || len(entry.Index) != 1 || entry.Index[0] != "exampleSensorIndex" {
		t.Errorf("entry index = %+v", entry)
	}
	if got := len(mod.Columns(entry)); got != 4 {
		t.Errorf("columns = %d, want 4", got)
	}
	// Textual convention enum resolves through the named type.
	state := mod.Lookup("exampleDeviceState")
	base, enum, _ := reg.ResolveSyntax(state.Syntax)
	if base != "INTEGER" || enum["degraded"] != 3 {
		t.Errorf("DeviceState resolves to %s %v", base, enum)
	}
	if mod.Imports["enterprises"] != "SNMPv2-SMI" {
		t.Errorf("imports = %v", mod.Imports)
	}
}

func TestParseSMIv1Trap(t *testing.T) {
	src := `
LEGACY-MIB DEFINITIONS ::= BEGIN
IMPORTS enterprises FROM RFC1155-SMI
        OBJECT-TYPE FROM RFC-1212
        TRAP-TYPE FROM RFC-1215;
legacy OBJECT IDENTIFIER ::= { enterprises 4242 }
legacyAlarm OBJECT-TYPE
    SYNTAX INTEGER
    ACCESS read-only
    STATUS mandatory
    DESCRIPTION "Alarm level."
    ::= { legacy 1 }
legacyTrap TRAP-TYPE
    ENTERPRISE legacy
    VARIABLES { legacyAlarm }
    DESCRIPTION "Something happened."
    ::= 7
END`
	mod, err := mib.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	reg := mib.NewRegistry(mod)
	oid, ok := reg.OID("legacyTrap")
	if !ok || oid.String() != "1.3.6.1.4.1.4242.0.7" {
		t.Fatalf("legacyTrap OID = %v (%v)", oid, ok)
	}
	if got := mod.Lookup("legacyAlarm").Access; got != "read-only" {
		t.Fatalf("access = %q", got)
	}
}

func TestRegistryNameResolution(t *testing.T) {
	reg, _ := loadExample(t)
	if got := reg.Format(snmp.MustOID("1.3.6.1.4.1.99999.1.1.0")); got != "exampleDeviceName.0" {
		t.Fatalf("Format = %q", got)
	}
	oid, err := reg.ParseOID("exampleSensorTemperature.3")
	if err != nil || oid.String() != "1.3.6.1.4.1.99999.1.5.1.3.3" {
		t.Fatalf("ParseOID = %v, %v", oid, err)
	}
	oid, err = reg.ParseOID("1.3.6.1.2.1.1.1.0")
	if err != nil || oid.String() != "1.3.6.1.2.1.1.1.0" {
		t.Fatalf("ParseOID numeric = %v, %v", oid, err)
	}
	if _, err := reg.ParseOID("noSuchName.0"); err == nil {
		t.Fatal("ParseOID of unknown name succeeded")
	}
}

func TestGenerateCompiles(t *testing.T) {
	reg, mod := loadExample(t)
	src, err := mib.Generate(reg, mod, mib.GenerateOptions{Package: "examplemib"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type ExampleMIB struct", "func NewExampleMIB()",
		"ExampleModeMaintenance", "DeviceStateDegraded",
		"OIDExampleSensorTable", "IsRowStatus: true",
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("generated code missing %q", want)
		}
	}
	// Compile it in a throwaway module against the local snmp4go.
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not in PATH")
	}
	dir := t.TempDir()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module examplemib\n\ngo 1.27\n\nrequire github.com/wasim-nihal/snmp4go v0.0.0\n\nreplace github.com/wasim-nihal/snmp4go => "+root+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "example_mib.go"), src, 0o644)
	cmd := exec.Command(goBin, "build", "./...")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated code does not compile: %v\n%s", err, out)
	}
}

// The committed generated example, exercised end to end.
func TestGeneratedMIBEndToEnd(t *testing.T) {
	example := generated.NewExampleMIB()
	example.ExampleDeviceName.SetValue("sensor-hub")
	example.ExampleDeviceState.SetValue(generated.DeviceStateUp)
	example.ExampleSensorTable.AddRow(snmp.OID{1}, map[uint32]snmp.Value{
		2: snmp.StringValue("cpu"),
		3: snmp.Integer32Value(55),
		4: snmp.Integer32Value(snmp.RowStatusActive),
	})

	agent, err := snmp.NewAgent(snmp.AgentConfig{
		Communities: []snmp.Community{
			{Name: "private", Policy: snmp.ViewPolicy{
				Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	example.Register(agent)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go agent.ServeListener(context.Background(), ln)

	ctx := context.Background()
	client, err := snmp.Dial(ctx, snmp.Target{
		Network: "tcp", Address: ln.Addr().String(),
		Version: snmp.Version2c, Community: "private", Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	vbs, err := client.Get(ctx, generated.OIDExampleDeviceName.Append(0))
	if err != nil || string(vbs[0].Value.Bytes) != "sensor-hub" {
		t.Fatalf("device name = %v, %v", vbs, err)
	}
	// SET the generated enum scalar.
	if _, err := client.Set(ctx, snmp.Varbind{OID: generated.OIDExampleMode.Append(0), Value: snmp.Integer32Value(generated.ExampleModeMaintenance)}); err != nil {
		t.Fatal(err)
	}
	if example.ExampleMode.Value() != generated.ExampleModeMaintenance {
		t.Fatalf("mode = %d", example.ExampleMode.Value())
	}
	// Create a sensor row over SNMP through the generated table.
	descr := generated.OIDExampleSensorDescr.Append(2)
	status := generated.OIDExampleSensorStatus.Append(2)
	if _, err := client.Set(ctx,
		snmp.Varbind{OID: descr, Value: snmp.StringValue("gpu")},
		snmp.Varbind{OID: status, Value: snmp.Integer32Value(snmp.RowStatusCreateAndGo)},
	); err != nil {
		t.Fatalf("create sensor row: %v", err)
	}
	all, err := client.WalkAll(ctx, generated.OIDExampleSensorTable)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 6 { // 2 rows x 3 readable columns
		t.Fatalf("sensor walk = %d varbinds: %v", len(all), all)
	}
}
