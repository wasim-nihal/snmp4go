package snmp4go

import (
	"encoding/hex"
	"testing"
)

// RFC 3414 Appendix A.3: passphrase "maplesyrup", engine ID
// 00 00 00 00 00 00 00 00 00 00 00 02.
func TestPasswordToKeyRFC3414Vectors(t *testing.T) {
	engineID, _ := hex.DecodeString("000000000000000000000002")
	cases := []struct {
		auth AuthProtocol
		want string
	}{
		{AuthMD5, "526f5eed9fcce26f8964c2930787d82b"},
		{AuthSHA1, "6695febc9288e36282235fc7151f128497b38f3f"},
	}
	for _, tc := range cases {
		got := hex.EncodeToString(passwordToKey(tc.auth, "maplesyrup", engineID))
		if got != tc.want {
			t.Errorf("%s localised key = %s, want %s", tc.auth, got, tc.want)
		}
	}
}
