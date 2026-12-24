package snmp4go_test

// Extensive end-to-end tests: a real manager talking to a real agent
// over real sockets, across versions, security levels and operations.
// Transport note: these run over TCP because some sandboxes block UDP
// sendto; the UDP serving path is covered via an in-memory PacketConn
// in snmp4go_test.go, and protocol handling above transport is shared.

import (
	"context"
	"testing"

	snmp "github.com/wasim-nihal/snmp4go"
)

func alice() *snmp.User {
	return &snmp.User{
		Name: "alice", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password",
		PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password",
	}
}

// Every protocol version can GET, GETNEXT, SET and walk; GETBULK
// works everywhere except v1.
func TestE2EVersionMatrix(t *testing.T) {
	agent, mode, _ := testAgent(t)
	addr := serveAgent(t, agent)
	ctx := context.Background()

	targets := map[string]snmp.Target{
		"v1":  {Address: addr, Version: snmp.Version1, Community: "private"},
		"v2c": {Address: addr, Version: snmp.Version2c, Community: "private"},
		"v3":  {Address: addr, Version: snmp.Version3, User: alice()},
	}
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			client := dial(t, target)
			vbs, err := client.Get(ctx, oidTemp.Append(0))
			if err != nil || vbs[0].Value.Int != 42 {
				t.Fatalf("GET = %v, %v", vbs, err)
			}
			vbs, err = client.GetNext(ctx, oidTemp)
			if err != nil || !vbs[0].OID.Equal(oidTemp.Append(0)) {
				t.Fatalf("GETNEXT = %v, %v", vbs, err)
			}
			if _, err := client.Set(ctx, snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(2)}); err != nil {
				t.Fatalf("SET: %v", err)
			}
			if mode.Value() != 2 {
				t.Fatalf("mode = %d after SET", mode.Value())
			}
			all, err := client.WalkAll(ctx, snmp.OIDSystem)
			if err != nil || len(all) != 32 {
				t.Fatalf("walk system = %d varbinds, %v", len(all), err)
			}
			if target.Version == snmp.Version1 {
				if _, err := client.GetBulk(ctx, 0, 5, snmp.OIDSystem); err == nil {
					t.Fatal("GETBULK should be rejected for v1")
				}
			} else {
				vbs, err = client.GetBulk(ctx, 0, 3, snmp.OIDSystem)
				if err != nil || len(vbs) != 3 {
					t.Fatalf("GETBULK = %v, %v", vbs, err)
				}
			}
		})
	}
}

// Every USM auth/priv combination the library claims to support,
// exercised manager-to-agent with GET and SET.
func TestE2EUSMMatrix(t *testing.T) {
	combos := []struct {
		name string
		user *snmp.User
	}{
		{"noAuthNoPriv", &snmp.User{Name: "u-none"}},
		{"MD5", &snmp.User{Name: "u-md5", AuthProtocol: snmp.AuthMD5, AuthPassphrase: "auth-password"}},
		{"MD5/DES", &snmp.User{Name: "u-md5des", AuthProtocol: snmp.AuthMD5, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivDES, PrivPassphrase: "priv-password"}},
		{"SHA1/AES128", &snmp.User{Name: "u-sha1", AuthProtocol: snmp.AuthSHA1, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"}},
		{"SHA224/AES128", &snmp.User{Name: "u-sha224", AuthProtocol: snmp.AuthSHA224, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES128, PrivPassphrase: "priv-password"}},
		{"SHA256/AES192", &snmp.User{Name: "u-sha256", AuthProtocol: snmp.AuthSHA256, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES192, PrivPassphrase: "priv-password"}},
		{"SHA384/AES256", &snmp.User{Name: "u-sha384", AuthProtocol: snmp.AuthSHA384, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivAES256, PrivPassphrase: "priv-password"}},
		{"SHA512/DES", &snmp.User{Name: "u-sha512", AuthProtocol: snmp.AuthSHA512, AuthPassphrase: "auth-password", PrivProtocol: snmp.PrivDES, PrivPassphrase: "priv-password"}},
	}
	var users []*snmp.User
	policies := map[string]snmp.ViewPolicy{}
	for _, c := range combos {
		users = append(users, c.user)
		policies[c.user.Name] = snmp.ViewPolicy{Read: snmp.View{All: true}, Write: snmp.View{All: true}}
	}
	mode := snmp.Int32Scalar(oidMode, snmp.ReadWrite, 1)
	agent, err := snmp.NewAgent(snmp.AgentConfig{
		EngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x09},
		Users:    users, UserPolicies: policies,
	})
	if err != nil {
		t.Fatal(err)
	}
	agent.Register(snmp.Int32Scalar(oidTemp, snmp.ReadOnly, 42), mode)
	addr := serveAgent(t, agent)
	ctx := context.Background()

	for _, c := range combos {
		t.Run(c.name, func(t *testing.T) {
			client := dial(t, snmp.Target{Address: addr, Version: snmp.Version3, User: c.user})
			vbs, err := client.Get(ctx, oidTemp.Append(0))
			if err != nil || vbs[0].Value.Int != 42 {
				t.Fatalf("GET = %v, %v", vbs, err)
			}
			if _, err := client.Set(ctx, snmp.Varbind{oidMode.Append(0), snmp.Integer32Value(2)}); err != nil {
				t.Fatalf("SET: %v", err)
			}
			if mode.Value() != 2 {
				t.Fatalf("mode = %d", mode.Value())
			}
			mode.SetValue(1)
		})
	}
}
