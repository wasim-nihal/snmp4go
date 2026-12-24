// Command interop is an external end-to-end check: the established
// gosnmp library acts as manager against a snmp4go agent, across
// SNMPv1, v2c and several SNMPv3 auth/priv combinations. It lives in
// its own module so the library itself stays dependency-free.
//
//	go run ./e2e/interop   (from the repository root, via its module)
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/gosnmp/gosnmp"
	snmp "github.com/wasim-nihal/snmp4go"
)

var failures int

func check(name string, err error) {
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		failures++
	} else {
		fmt.Printf("ok   %s\n", name)
	}
}

func main() {
	mode := snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.2"), snmp.ReadWrite, 1)
	users := []*snmp.User{
		{Name: "md5des", AuthProtocol: snmp.AuthMD5, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivDES, PrivPassphrase: "priv-password"},
		{Name: "sha1aes", AuthProtocol: snmp.AuthSHA1, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"},
		{Name: "sha256aes", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"},
	}
	policies := map[string]snmp.ViewPolicy{}
	for _, u := range users {
		policies[u.Name] = snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}
	}
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		System: snmp.SystemConfig{Descr: "interop agent", Name: "interop"},
		Communities: []snmp.Community{
			{Name: "public", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}}},
			{Name: "private", Policy: snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}},
		},
		Users: users, UserPolicies: policies,
	})
	if err != nil {
		panic(err)
	}
	agent.Register(
		snmp.Int32Scalar(snmp.MustOID("1.3.6.1.4.1.99999.1.1"), snmp.ReadOnly, 42),
		mode,
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go agent.ServeListener(context.Background(), ln)
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port uint16
	fmt.Sscan(portStr, &port)
	fmt.Println("snmp4go agent on tcp", ln.Addr())

	base := func() *gosnmp.GoSNMP {
		return &gosnmp.GoSNMP{
			Target: "127.0.0.1", Port: port, Transport: "tcp",
			Timeout: 2 * time.Second, Retries: 0,
		}
	}
	getTemp := func(c *gosnmp.GoSNMP) error {
		res, err := c.Get([]string{"1.3.6.1.4.1.99999.1.1.0"})
		if err != nil {
			return err
		}
		if len(res.Variables) != 1 || res.Variables[0].Value != 42 {
			return fmt.Errorf("unexpected variables: %+v", res.Variables)
		}
		return nil
	}

	// SNMPv1
	c := base()
	c.Version, c.Community = gosnmp.Version1, "public"
	if err := c.Connect(); err == nil {
		check("gosnmp v1 GET", getTemp(c))
		c.Conn.Close()
	} else {
		check("gosnmp v1 connect", err)
	}

	// SNMPv2c: GET, BulkWalk, SET
	c = base()
	c.Version, c.Community = gosnmp.Version2c, "private"
	if err := c.Connect(); err == nil {
		check("gosnmp v2c GET", getTemp(c))
		walk, err := c.BulkWalkAll("1.3.6.1.2.1.1")
		if err == nil && len(walk) != 32 {
			err = fmt.Errorf("walk returned %d varbinds, want 32", len(walk))
		}
		check("gosnmp v2c BulkWalk system group", err)
		_, err = c.Set([]gosnmp.SnmpPDU{{
			Name: "1.3.6.1.4.1.99999.1.2.0", Type: gosnmp.Integer, Value: 2,
		}})
		if err == nil && mode.Value() != 2 {
			err = fmt.Errorf("mode = %d after gosnmp SET", mode.Value())
		}
		check("gosnmp v2c SET", err)
		c.Conn.Close()
	} else {
		check("gosnmp v2c connect", err)
	}

	// SNMPv3 authPriv combinations
	v3 := []struct {
		name string
		user string
		auth gosnmp.SnmpV3AuthProtocol
		priv gosnmp.SnmpV3PrivProtocol
	}{
		{"MD5/DES", "md5des", gosnmp.MD5, gosnmp.DES},
		{"SHA1/AES", "sha1aes", gosnmp.SHA, gosnmp.AES},
		{"SHA256/AES", "sha256aes", gosnmp.SHA256, gosnmp.AES},
	}
	for _, tc := range v3 {
		c = base()
		c.Version = gosnmp.Version3
		c.SecurityModel = gosnmp.UserSecurityModel
		c.MsgFlags = gosnmp.AuthPriv
		c.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 tc.user,
			AuthenticationProtocol:   tc.auth,
			AuthenticationPassphrase: "auth-password",
			PrivacyProtocol:          tc.priv,
			PrivacyPassphrase:        "priv-password",
		}
		if err := c.Connect(); err != nil {
			check("gosnmp v3 "+tc.name+" connect", err)
			continue
		}
		check("gosnmp v3 "+tc.name+" GET", getTemp(c))
		c.Conn.Close()
	}

	if failures > 0 {
		fmt.Printf("\n%d interop checks FAILED\n", failures)
		os.Exit(1)
	}
	fmt.Println("\nall interop checks passed")
}
