package snmp4go

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"
)

// AuthProtocol is a USM authentication protocol (RFC 3414, RFC 7860).
type AuthProtocol uint8

const (
	AuthNone AuthProtocol = iota
	AuthMD5
	AuthSHA1
	AuthSHA224
	AuthSHA256
	AuthSHA384
	AuthSHA512
)

func (a AuthProtocol) String() string {
	switch a {
	case AuthNone:
		return "noAuth"
	case AuthMD5:
		return "MD5"
	case AuthSHA1:
		return "SHA-1"
	case AuthSHA224:
		return "SHA-224"
	case AuthSHA256:
		return "SHA-256"
	case AuthSHA384:
		return "SHA-384"
	case AuthSHA512:
		return "SHA-512"
	default:
		return fmt.Sprintf("AuthProtocol(%d)", uint8(a))
	}
}

func (a AuthProtocol) hashFunc() (func() hash.Hash, int, bool) {
	// Returns hash constructor and the truncated MAC length carried in
	// msgAuthenticationParameters (RFC 3414 section 6, RFC 7860 section 4).
	switch a {
	case AuthMD5:
		return md5.New, 12, true
	case AuthSHA1:
		return sha1.New, 12, true
	case AuthSHA224:
		return sha256.New224, 16, true
	case AuthSHA256:
		return sha256.New, 24, true
	case AuthSHA384:
		return sha512.New384, 32, true
	case AuthSHA512:
		return sha512.New, 48, true
	default:
		return nil, 0, false
	}
}

// PrivProtocol is a USM privacy protocol (RFC 3414 DES, RFC 3826 AES).
// AES-192 and AES-256 follow draft-blumenthal-aes-usm; they are not
// IETF standards and are provided for interoperability with other
// SNMP implementations that support them.
type PrivProtocol uint8

const (
	PrivNone PrivProtocol = iota
	PrivDES
	PrivAES128
	PrivAES192
	PrivAES256
)

func (p PrivProtocol) String() string {
	switch p {
	case PrivNone:
		return "noPriv"
	case PrivDES:
		return "DES"
	case PrivAES128:
		return "AES-128"
	case PrivAES192:
		return "AES-192"
	case PrivAES256:
		return "AES-256"
	default:
		return fmt.Sprintf("PrivProtocol(%d)", uint8(p))
	}
}

func (p PrivProtocol) keyLen() int {
	switch p {
	case PrivDES:
		return 16 // 8-byte key + 8-byte pre-IV
	case PrivAES128:
		return 16
	case PrivAES192:
		return 24
	case PrivAES256:
		return 32
	default:
		return 0
	}
}

// SecurityLevel is the USM security level of a message.
type SecurityLevel uint8

const (
	NoAuthNoPriv SecurityLevel = iota
	AuthNoPriv
	AuthPriv
)

func (l SecurityLevel) String() string {
	switch l {
	case NoAuthNoPriv:
		return "noAuthNoPriv"
	case AuthNoPriv:
		return "authNoPriv"
	case AuthPriv:
		return "authPriv"
	default:
		return fmt.Sprintf("SecurityLevel(%d)", uint8(l))
	}
}

// User is a USM user, configured programmatically. Passphrases must be
// at least 8 characters (RFC 3414 section 11.2). Keys are derived and
// localised per authoritative engine ID on first use and cached.
type User struct {
	Name           string
	AuthProtocol   AuthProtocol
	AuthPassphrase string
	PrivProtocol   PrivProtocol
	PrivPassphrase string // defaults to AuthPassphrase if empty
}

// Localised-key cache. RFC 3414 password-to-key hashes 1 MiB, so
// deriving keys per message would dominate request cost. The cache
// is package-level (User values are copied when cloned/updated, so
// it cannot live in the struct) and keyed by protocol, passphrase
// and engine ID. It is cleared when it grows past a bound.
var (
	keyCacheMu sync.RWMutex
	keyCache   = map[string][]byte{}
)

func (u *User) cachedKey(kind string, engineID []byte, passphrase string, derive func() []byte) []byte {
	cacheKey := kind + "\x00" + string(engineID) + "\x00" + passphrase +
		"\x00" + string(rune(u.AuthProtocol)) + string(rune(u.PrivProtocol))
	keyCacheMu.RLock()
	key, ok := keyCache[cacheKey]
	keyCacheMu.RUnlock()
	if ok {
		return key
	}
	key = derive()
	keyCacheMu.Lock()
	if len(keyCache) >= 1024 {
		keyCache = map[string][]byte{}
	}
	keyCache[cacheKey] = key
	keyCacheMu.Unlock()
	return key
}

// Level returns the security level this user provides.
func (u *User) Level() SecurityLevel {
	if u == nil || u.AuthProtocol == AuthNone {
		return NoAuthNoPriv
	}
	if u.PrivProtocol == PrivNone {
		return AuthNoPriv
	}
	return AuthPriv
}

func (u *User) validate() error {
	if u.Name == "" {
		return errors.New("snmp4go: USM user name is empty")
	}
	if len(u.Name) > 32 {
		return fmt.Errorf("snmp4go: USM user name %q longer than 32 octets", u.Name)
	}
	if u.AuthProtocol > AuthSHA512 {
		return fmt.Errorf("snmp4go: user %q: unknown auth protocol %d", u.Name, uint8(u.AuthProtocol))
	}
	if u.PrivProtocol > PrivAES256 {
		return fmt.Errorf("snmp4go: user %q: unknown priv protocol %d", u.Name, uint8(u.PrivProtocol))
	}
	if u.AuthProtocol != AuthNone && len(u.AuthPassphrase) < 8 {
		return fmt.Errorf("snmp4go: user %q: auth passphrase shorter than 8 characters", u.Name)
	}
	if u.PrivProtocol != PrivNone {
		if u.AuthProtocol == AuthNone {
			return fmt.Errorf("snmp4go: user %q: privacy requires authentication", u.Name)
		}
		pp := u.PrivPassphrase
		if pp == "" {
			pp = u.AuthPassphrase
		}
		if len(pp) < 8 {
			return fmt.Errorf("snmp4go: user %q: priv passphrase shorter than 8 characters", u.Name)
		}
	}
	return nil
}

// passwordToKey implements RFC 3414 Appendix A: hash the passphrase
// repeated to fill 1 MiB, then localise with the engine ID.
func passwordToKey(auth AuthProtocol, passphrase string, engineID []byte) []byte {
	newHash, _, ok := auth.hashFunc()
	if !ok || passphrase == "" {
		return nil // invalid protocol/passphrase; callers validate first
	}
	h := newHash()
	pw := []byte(passphrase)
	const total = 1024 * 1024
	buf := make([]byte, 0, 64)
	for written := 0; written < total; {
		for _, b := range pw {
			buf = append(buf, b)
			if len(buf) == 64 {
				h.Write(buf)
				buf = buf[:0]
			}
			written++
			if written >= total {
				break
			}
		}
	}
	if len(buf) > 0 {
		h.Write(buf)
	}
	ku := h.Sum(nil)
	h.Reset()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

// authKey returns the localised authentication key for an engine.
func (u *User) authKey(engineID []byte) []byte {
	return u.cachedKey("auth", engineID, u.AuthPassphrase, func() []byte {
		return passwordToKey(u.AuthProtocol, u.AuthPassphrase, engineID)
	})
}

// privKey returns the localised privacy key, extended with the
// Blumenthal key-extension algorithm when the hash output is shorter
// than the cipher key (AES-192/256).
func (u *User) privKey(engineID []byte) []byte {
	pp := u.PrivPassphrase
	if pp == "" {
		pp = u.AuthPassphrase
	}
	return u.cachedKey("priv", engineID, pp, func() []byte {
		return u.derivePrivKey(engineID, pp)
	})
}

func (u *User) derivePrivKey(engineID []byte, pp string) []byte {
	key := passwordToKey(u.AuthProtocol, pp, engineID)
	need := u.PrivProtocol.keyLen()
	if len(key) >= need {
		return key[:need]
	}
	newHash, _, _ := u.AuthProtocol.hashFunc()
	for len(key) < need {
		h := newHash()
		h.Write(key)
		key = append(key, h.Sum(nil)...)
	}
	return key[:need]
}

// sign computes the truncated HMAC over a whole message whose
// authentication parameters have been zeroed (RFC 3414 section 6.3).
func (u *User) sign(engineID, msg []byte) []byte {
	newHash, macLen, _ := u.AuthProtocol.hashFunc()
	mac := hmac.New(newHash, u.authKey(engineID))
	mac.Write(msg)
	return mac.Sum(nil)[:macLen]
}

func (u *User) verify(engineID, msg, want []byte) bool {
	return hmac.Equal(u.sign(engineID, msg), want)
}

// encrypt encrypts a scopedPDU and returns ciphertext and the
// msgPrivacyParameters (salt) to carry in the message.
func (u *User) encrypt(engineID []byte, boots, engineTime int32, plaintext []byte) (ciphertext, salt []byte, err error) {
	key := u.privKey(engineID)
	switch u.PrivProtocol {
	case PrivDES:
		block, err := des.NewCipher(key[:8])
		if err != nil {
			return nil, nil, err
		}
		salt = make([]byte, 8)
		binary.BigEndian.PutUint32(salt[0:4], uint32(boots))
		if _, err := rand.Read(salt[4:8]); err != nil {
			return nil, nil, err
		}
		iv := make([]byte, 8)
		for i := range iv {
			iv[i] = key[8+i] ^ salt[i]
		}
		// Pad to a multiple of 8 with arbitrary bytes; the plaintext
		// is BER, so the receiver can ignore the padding by length.
		padded := append([]byte(nil), plaintext...)
		if rem := len(padded) % 8; rem != 0 {
			padded = append(padded, make([]byte, 8-rem)...)
		}
		ciphertext = make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
		return ciphertext, salt, nil
	case PrivAES128, PrivAES192, PrivAES256:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, err
		}
		salt = make([]byte, 8)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		iv := make([]byte, 16)
		binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
		binary.BigEndian.PutUint32(iv[4:8], uint32(engineTime))
		copy(iv[8:16], salt)
		ciphertext = make([]byte, len(plaintext))
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(ciphertext, plaintext)
		return ciphertext, salt, nil
	default:
		return nil, nil, fmt.Errorf("snmp4go: unsupported privacy protocol %s", u.PrivProtocol)
	}
}

func (u *User) decrypt(engineID []byte, boots, engineTime int32, salt, ciphertext []byte) ([]byte, error) {
	key := u.privKey(engineID)
	switch u.PrivProtocol {
	case PrivDES:
		if len(salt) != 8 || len(ciphertext)%8 != 0 {
			return nil, errors.New("snmp4go: malformed DES privacy parameters")
		}
		block, err := des.NewCipher(key[:8])
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 8)
		for i := range iv {
			iv[i] = key[8+i] ^ salt[i]
		}
		plain := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
		return plain, nil
	case PrivAES128, PrivAES192, PrivAES256:
		if len(salt) != 8 {
			return nil, errors.New("snmp4go: malformed AES privacy parameters")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 16)
		binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
		binary.BigEndian.PutUint32(iv[4:8], uint32(engineTime))
		copy(iv[8:16], salt)
		plain := make([]byte, len(ciphertext))
		cipher.NewCFBDecrypter(block, iv).XORKeyStream(plain, ciphertext)
		return plain, nil
	default:
		return nil, fmt.Errorf("snmp4go: unsupported privacy protocol %s", u.PrivProtocol)
	}
}
