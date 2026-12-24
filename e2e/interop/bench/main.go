// Command bench compares manager throughput: snmp4go vs gosnmp,
// both against the same snmp4go agent over loopback TCP, plus
// agent saturation under parallel managers. If SNMPD_ADDR is set
// (host:port of a net-snmp snmpd), both managers are also measured
// against snmpd.
//
//	cd e2e/interop && go run ./bench
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"
	snmp "github.com/wasim-nihal/snmp4go"
)

const duration = 3 * time.Second

var tempOID = snmp.MustOID("1.3.6.1.4.1.99999.1.1.0")

func measure(name string, workers int, fn func(worker int) error) {
	var ops atomic.Int64
	var errs atomic.Int64
	deadline := time.Now().Add(duration)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for time.Now().Before(deadline) {
				if err := fn(worker); err != nil {
					errs.Add(1)
				} else {
					ops.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	fmt.Printf("%-46s workers=%-3d %8.0f ops/s  (%d errors)\n",
		name, workers, float64(ops.Load())/duration.Seconds(), errs.Load())
}

func startAgent() (addr string, cleanup func()) {
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x09, 0x09, 0x09},
		System:   snmp.SystemConfig{Descr: "bench agent", Name: "bench"},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
		},
		Users: []*snmp.User{{Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128,
			PrivPassphrase: "priv-password"}},
		UserPolicies: map[string]snmp.ViewPolicy{
			"alice": {Read: snmp.View{All: true}},
		},
	})
	if err != nil {
		panic(err)
	}
	table := snmp.NewTable(snmp.MustOID("1.3.6.1.4.1.99999.2"), []snmp.Column{
		{ID: 2, Access: snmp.ReadCreate, Kind: snmp.KindOctetString},
		{ID: 3, Access: snmp.ReadOnly, Kind: snmp.KindGauge32},
		{ID: 5, Access: snmp.ReadCreate, Kind: snmp.KindInteger32, IsRowStatus: true},
	})
	for i := 1; i <= 500; i++ {
		table.AddRow(snmp.OID{uint32(i)}, map[uint32]snmp.Value{
			2: snmp.StringValue(fmt.Sprintf("eth%d", i)),
			3: snmp.Gauge32Value(uint32(i * 1000)),
			5: snmp.Integer32Value(snmp.RowStatusActive),
		})
	}
	agent.Register(snmp.Int32Scalar(tempOID[:len(tempOID)-1], snmp.ReadOnly, 42), table)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go agent.ServeListener(context.Background(), ln)
	return ln.Addr().String(), func() { ln.Close() }
}

func snmp4goClient(addr string, v3 bool) *snmp.Client {
	target := snmp.Target{Network: "tcp", Address: addr, Timeout: 5 * time.Second}
	if v3 {
		target.Version = snmp.Version3
		target.User = &snmp.User{Name: "alice", AuthProtocol: snmp.AuthSHA256,
			AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128,
			PrivPassphrase: "priv-password"}
	} else {
		target.Version = snmp.Version2c
		target.Community = "public"
	}
	client, err := snmp.Dial(context.Background(), target)
	if err != nil {
		panic(err)
	}
	return client
}

func gosnmpClient(addr string, v3 bool) *gosnmp.GoSNMP {
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	g := &gosnmp.GoSNMP{
		Target: host, Port: uint16(port), Transport: "tcp",
		Timeout: 5 * time.Second, Retries: 0, MaxOids: 60,
	}
	if v3 {
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		g.MsgFlags = gosnmp.AuthPriv
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 "alice",
			AuthenticationProtocol:   gosnmp.SHA256,
			AuthenticationPassphrase: "auth-password",
			PrivacyProtocol:          gosnmp.AES,
			PrivacyPassphrase:        "priv-password",
		}
	} else {
		g.Version = gosnmp.Version2c
		g.Community = "public"
	}
	if err := g.Connect(); err != nil {
		panic(err)
	}
	return g
}

func main() {
	addr, cleanup := startAgent()
	defer cleanup()
	ctx := context.Background()
	fmt.Printf("snmp4go agent at %s, %s per measurement\n\n", addr, duration)

	// Sequential GET, one connection each. A single client
	// serialises requests, so this is round-trip latency.
	c := snmp4goClient(addr, false)
	measure("snmp4go manager v2c GET", 1, func(int) error {
		_, err := c.Get(ctx, tempOID)
		return err
	})
	c.Close()
	g := gosnmpClient(addr, false)
	measure("gosnmp manager v2c GET", 1, func(int) error {
		_, err := g.Get([]string{tempOID.String()})
		return err
	})
	g.Conn.Close()

	c3 := snmp4goClient(addr, true)
	measure("snmp4go manager v3 authPriv GET", 1, func(int) error {
		_, err := c3.Get(ctx, tempOID)
		return err
	})
	c3.Close()
	g3 := gosnmpClient(addr, true)
	measure("gosnmp manager v3 authPriv GET", 1, func(int) error {
		_, err := g3.Get([]string{tempOID.String()})
		return err
	})
	g3.Conn.Close()

	// Bulk walk of the 500-row table (1500 varbinds).
	c = snmp4goClient(addr, false)
	measure("snmp4go manager BulkWalk 500-row table", 1, func(int) error {
		vbs, err := c.BulkWalkAll(ctx, snmp.MustOID("1.3.6.1.4.1.99999.2"))
		if err == nil && len(vbs) != 1500 {
			err = fmt.Errorf("got %d varbinds", len(vbs))
		}
		return err
	})
	c.Close()
	g = gosnmpClient(addr, false)
	measure("gosnmp manager BulkWalk 500-row table", 1, func(int) error {
		vbs, err := g.BulkWalkAll("1.3.6.1.4.1.99999.2")
		if err == nil && len(vbs) != 1500 {
			err = fmt.Errorf("got %d varbinds", len(vbs))
		}
		return err
	})
	g.Conn.Close()

	// Agent saturation: parallel managers, each own connection.
	for _, workers := range []int{4, 16, 64} {
		clients := make([]*snmp.Client, workers)
		for i := range clients {
			clients[i] = snmp4goClient(addr, false)
		}
		measure("snmp4go agent v2c GET (parallel managers)", workers, func(worker int) error {
			_, err := clients[worker].Get(ctx, tempOID)
			return err
		})
		for _, client := range clients {
			client.Close()
		}
	}

	// Optional: both managers against net-snmp snmpd.
	if snmpd := os.Getenv("SNMPD_ADDR"); snmpd != "" {
		fmt.Printf("\nnet-snmp snmpd at %s\n\n", snmpd)
		sysDescr := snmp.OIDSysDescr.Append(0)
		c := snmp4goClient(snmpd, false)
		measure("snmp4go manager v2c GET vs snmpd", 1, func(int) error {
			_, err := c.Get(ctx, sysDescr)
			return err
		})
		c.Close()
		g := gosnmpClient(snmpd, false)
		measure("gosnmp manager v2c GET vs snmpd", 1, func(int) error {
			_, err := g.Get([]string{sysDescr.String()})
			return err
		})
		g.Conn.Close()
	}
}
