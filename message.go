package snmp4go

import (
	"errors"
	"fmt"
)

// Security models (RFC 3411 section 3.1.1).
const (
	SecurityModelSNMPv1  = 1
	SecurityModelSNMPv2c = 2
	SecurityModelUSM     = 3
	SecurityModelTSM     = 4 // reserved for future TLS/DTLS support
)

// msgFlags bits (RFC 3412 section 6.4).
const (
	flagAuth       = 0x01
	flagPriv       = 0x02
	flagReportable = 0x04
)

// USM statistics counter OIDs carried in Report PDUs (RFC 3414 section 5).
var (
	OIDUsmUnsupportedSecLevels = MustOID("1.3.6.1.6.3.15.1.1.1.0")
	OIDUsmNotInTimeWindows     = MustOID("1.3.6.1.6.3.15.1.1.2.0")
	OIDUsmUnknownUserNames     = MustOID("1.3.6.1.6.3.15.1.1.3.0")
	OIDUsmUnknownEngineIDs     = MustOID("1.3.6.1.6.3.15.1.1.4.0")
	OIDUsmWrongDigests         = MustOID("1.3.6.1.6.3.15.1.1.5.0")
	OIDUsmDecryptionErrors     = MustOID("1.3.6.1.6.3.15.1.1.6.0")
)

// SecurityError describes a USM processing failure. Counter is the
// usmStats counter OID an agent should report (RFC 3414 section 3.2).
type SecurityError struct {
	Counter OID
	Reason  string
}

func (e *SecurityError) Error() string { return "snmp4go: USM: " + e.Reason }

// Message is a whole SNMP message: the version-specific header plus a
// PDU. For v1/v2c only Version, Community and PDU are used. For v3 the
// remaining fields carry the RFC 3412 header and USM security
// parameters. User, when set, is used to sign/encrypt on encode and is
// filled in on decode when the user is known; it is never serialised.
type Message struct {
	Version   Version
	Community string
	PDU       *PDU

	// SNMPv3 header (RFC 3412 section 6).
	MsgID         int32
	MsgMaxSize    int32
	Reportable    bool
	SecurityModel int32

	// USM security parameters (RFC 3414 section 2.4).
	EngineID     []byte // authoritative engine ID
	EngineBoots  int32
	EngineTime   int32
	UserName     string
	AuthParams   []byte
	PrivParams   []byte
	SecurityName string // community or user name, for access control
	Level        SecurityLevel
	User         *User

	// ScopedPDU context (RFC 3412 section 6.5).
	ContextEngineID []byte
	ContextName     string
}

// Encode serialises the message, applying USM authentication and
// privacy when Version is Version3 and User is set.
func (m *Message) Encode() ([]byte, error) {
	if m.PDU == nil {
		return nil, errors.New("snmp4go: message has no PDU")
	}
	pduBytes, err := m.PDU.encode()
	if err != nil {
		return nil, err
	}
	switch m.Version {
	case Version1, Version2c:
		var body []byte
		body = appendInteger(body, int64(m.Version))
		body = appendTLV(body, tagOctetString, []byte(m.Community))
		body = append(body, pduBytes...)
		return appendTLV(nil, tagSequence, body), nil
	case Version3:
		return m.encodeV3(pduBytes)
	default:
		return nil, fmt.Errorf("snmp4go: unsupported version %d", int32(m.Version))
	}
}

func (m *Message) encodeV3(pduBytes []byte) ([]byte, error) {
	level := NoAuthNoPriv
	if m.User != nil {
		if err := m.User.validate(); err != nil {
			return nil, err
		}
		level = m.User.Level()
		if m.UserName == "" {
			m.UserName = m.User.Name
		}
	}
	var flags byte
	if level >= AuthNoPriv {
		flags |= flagAuth
	}
	if level == AuthPriv {
		flags |= flagPriv
	}
	if m.Reportable {
		flags |= flagReportable
	}
	maxSize := m.MsgMaxSize
	if maxSize == 0 {
		maxSize = 65507
	}
	secModel := m.SecurityModel
	if secModel == 0 {
		secModel = SecurityModelUSM
	}

	// ScopedPDU: SEQUENCE { contextEngineID, contextName, PDU },
	// encrypted as an OCTET STRING when privacy is applied.
	var scoped []byte
	scoped = appendTLV(scoped, tagOctetString, m.ContextEngineID)
	scoped = appendTLV(scoped, tagOctetString, []byte(m.ContextName))
	scoped = append(scoped, pduBytes...)
	scoped = appendTLV(nil, tagSequence, scoped)

	var privParams []byte
	var scopedField []byte
	if level == AuthPriv {
		ct, salt, err := m.User.encrypt(m.EngineID, m.EngineBoots, m.EngineTime, scoped)
		if err != nil {
			return nil, err
		}
		privParams = salt
		scopedField = appendTLV(nil, tagOctetString, ct)
	} else {
		scopedField = scoped
	}

	// Header data: SEQUENCE { msgID, msgMaxSize, msgFlags, securityModel }.
	var header []byte
	header = appendInteger(header, int64(m.MsgID))
	header = appendInteger(header, int64(maxSize))
	header = appendTLV(header, tagOctetString, []byte{flags})
	header = appendInteger(header, int64(secModel))
	header = appendTLV(nil, tagSequence, header)

	// Security parameters, tracking where the (zeroed) authentication
	// parameters land so the MAC can be written over them afterwards.
	var authPlaceholder []byte
	if level >= AuthNoPriv {
		_, macLen, _ := m.User.AuthProtocol.hashFunc()
		authPlaceholder = make([]byte, macLen)
	}
	var secContent []byte
	secContent = appendTLV(secContent, tagOctetString, m.EngineID)
	secContent = appendInteger(secContent, int64(m.EngineBoots))
	secContent = appendInteger(secContent, int64(m.EngineTime))
	secContent = appendTLV(secContent, tagOctetString, []byte(m.UserName))
	authOffInSec := len(secContent) + len(appendTLV(nil, tagOctetString, authPlaceholder)) - len(authPlaceholder)
	secContent = appendTLV(secContent, tagOctetString, authPlaceholder)
	secContent = appendTLV(secContent, tagOctetString, privParams)
	secSeq := appendTLV(nil, tagSequence, secContent)
	secField := appendTLV(nil, tagOctetString, secSeq)
	secShift := len(secField) - len(secContent) // octet-string + sequence headers

	versionField := appendInteger(nil, int64(Version3))
	bodyLen := len(versionField) + len(header) + len(secField) + len(scopedField)
	outerHeaderLen := len(appendTLV(nil, tagSequence, make([]byte, bodyLen))) - bodyLen

	var body []byte
	body = append(body, versionField...)
	body = append(body, header...)
	body = append(body, secField...)
	body = append(body, scopedField...)
	msg := appendTLV(nil, tagSequence, body)

	if level >= AuthNoPriv {
		authOff := outerHeaderLen + len(versionField) + len(header) + secShift + authOffInSec
		mac := m.User.sign(m.EngineID, msg)
		copy(msg[authOff:authOff+len(mac)], mac)
		m.AuthParams = mac
	}
	m.PrivParams = privParams
	m.Level = level
	return msg, nil
}

// DecodeMessage parses a message. For SNMPv3, users supplies the USM
// users known to this entity, keyed by user name; authentication is
// verified and privacy decrypted when the user is known. On a USM
// failure it returns the partially decoded message (enough to build a
// Report) together with a *SecurityError.
func DecodeMessage(data []byte, users map[string]*User) (*Message, error) {
	d := &decoder{buf: data}
	content, err := d.expect(tagSequence)
	if err != nil {
		return nil, err
	}
	if !d.done() {
		return nil, errors.New("snmp4go: trailing bytes after message")
	}
	inner := &decoder{buf: content}
	vc, err := inner.expect(tagInteger)
	if err != nil {
		return nil, err
	}
	vn, err := decodeSigned(vc)
	if err != nil {
		return nil, err
	}
	m := &Message{Version: Version(vn)}
	switch m.Version {
	case Version1, Version2c:
		cc, err := inner.expect(tagOctetString)
		if err != nil {
			return nil, err
		}
		m.Community = string(cc)
		m.SecurityName = m.Community
		tag, pc, err := inner.readTLV()
		if err != nil {
			return nil, err
		}
		if m.PDU, err = decodePDU(tag, pc); err != nil {
			return nil, err
		}
		return m, nil
	case Version3:
		// Offsets inside content must be rebased onto data for MAC
		// verification; content starts after the outer header.
		base := len(data) - len(content)
		return m.decodeV3(data, base, inner, users)
	default:
		return nil, fmt.Errorf("snmp4go: unsupported SNMP version %d", vn)
	}
}

func (m *Message) decodeV3(data []byte, base int, d *decoder, users map[string]*User) (*Message, error) {
	header, err := d.expect(tagSequence)
	if err != nil {
		return nil, err
	}
	hd := &decoder{buf: header}
	readInt := func(dec *decoder) (int64, error) {
		c, err := dec.expect(tagInteger)
		if err != nil {
			return 0, err
		}
		return decodeSigned(c)
	}
	if v, err := readInt(hd); err == nil {
		m.MsgID = int32(v)
	} else {
		return nil, err
	}
	if v, err := readInt(hd); err == nil {
		m.MsgMaxSize = int32(v)
	} else {
		return nil, err
	}
	flagsBytes, err := hd.expect(tagOctetString)
	if err != nil || len(flagsBytes) != 1 {
		return nil, errors.New("snmp4go: malformed msgFlags")
	}
	flags := flagsBytes[0]
	m.Reportable = flags&flagReportable != 0
	if flags&flagAuth != 0 {
		m.Level = AuthNoPriv
	}
	if flags&flagPriv != 0 {
		if flags&flagAuth == 0 {
			return m, &SecurityError{OIDUsmUnsupportedSecLevels, "privacy without authentication"}
		}
		m.Level = AuthPriv
	}
	if v, err := readInt(hd); err == nil {
		m.SecurityModel = int32(v)
	} else {
		return nil, err
	}
	if m.SecurityModel != SecurityModelUSM {
		return m, &SecurityError{OIDUsmUnsupportedSecLevels,
			fmt.Sprintf("unsupported security model %d", m.SecurityModel)}
	}

	secBytes, err := d.expect(tagOctetString)
	if err != nil {
		return nil, err
	}
	secContentOff := base + d.contentOff
	sd := &decoder{buf: secBytes}
	seqContent, err := sd.expect(tagSequence)
	if err != nil {
		return nil, err
	}
	seqOff := secContentOff + sd.contentOff
	sp := &decoder{buf: seqContent}
	if m.EngineID, err = sp.expect(tagOctetString); err != nil {
		return nil, err
	}
	m.EngineID = append([]byte(nil), m.EngineID...)
	if v, err := readInt(sp); err == nil {
		m.EngineBoots = int32(v)
	} else {
		return nil, err
	}
	if v, err := readInt(sp); err == nil {
		m.EngineTime = int32(v)
	} else {
		return nil, err
	}
	userBytes, err := sp.expect(tagOctetString)
	if err != nil {
		return nil, err
	}
	m.UserName = string(userBytes)
	m.SecurityName = m.UserName
	authParams, err := sp.expect(tagOctetString)
	if err != nil {
		return nil, err
	}
	authOff := seqOff + sp.contentOff
	m.AuthParams = append([]byte(nil), authParams...)
	if m.PrivParams, err = sp.expect(tagOctetString); err != nil {
		return nil, err
	}
	m.PrivParams = append([]byte(nil), m.PrivParams...)

	// Resolve the user and verify/decrypt before touching the PDU.
	var user *User
	if m.UserName != "" {
		user = users[m.UserName]
		if user == nil && m.Level > NoAuthNoPriv {
			return m, &SecurityError{OIDUsmUnknownUserNames,
				fmt.Sprintf("unknown user %q", m.UserName)}
		}
	}
	m.User = user
	if m.Level >= AuthNoPriv {
		if user == nil || user.AuthProtocol == AuthNone {
			return m, &SecurityError{OIDUsmUnsupportedSecLevels,
				"authentication requested for user without auth protocol"}
		}
		_, macLen, _ := user.AuthProtocol.hashFunc()
		if len(m.AuthParams) != macLen {
			return m, &SecurityError{OIDUsmWrongDigests, "bad authentication parameter length"}
		}
		zeroed := append([]byte(nil), data...)
		for i := 0; i < macLen; i++ {
			zeroed[authOff+i] = 0
		}
		if !user.verify(m.EngineID, zeroed, m.AuthParams) {
			return m, &SecurityError{OIDUsmWrongDigests, "authentication failure"}
		}
	}

	tag, scopedContent, err := d.readTLV()
	if err != nil {
		return nil, err
	}
	var scoped []byte
	if m.Level == AuthPriv {
		if tag != tagOctetString {
			return m, &SecurityError{OIDUsmDecryptionErrors, "encrypted scopedPDU is not an octet string"}
		}
		if user == nil || user.PrivProtocol == PrivNone {
			return m, &SecurityError{OIDUsmUnsupportedSecLevels,
				"privacy requested for user without priv protocol"}
		}
		plain, err := user.decrypt(m.EngineID, m.EngineBoots, m.EngineTime, m.PrivParams, scopedContent)
		if err != nil {
			return m, &SecurityError{OIDUsmDecryptionErrors, err.Error()}
		}
		// Strip DES padding by re-reading the BER length.
		pd := &decoder{buf: plain}
		innerScoped, err := pd.expect(tagSequence)
		if err != nil {
			return m, &SecurityError{OIDUsmDecryptionErrors, "decrypted scopedPDU is not valid BER"}
		}
		scoped = innerScoped
	} else {
		if tag != tagSequence {
			return nil, fmt.Errorf("snmp4go: scopedPDU tag 0x%02x, want SEQUENCE", tag)
		}
		scoped = scopedContent
	}

	sd2 := &decoder{buf: scoped}
	if m.ContextEngineID, err = sd2.expect(tagOctetString); err != nil {
		return nil, err
	}
	m.ContextEngineID = append([]byte(nil), m.ContextEngineID...)
	ctxName, err := sd2.expect(tagOctetString)
	if err != nil {
		return nil, err
	}
	m.ContextName = string(ctxName)
	ptag, pc, err := sd2.readTLV()
	if err != nil {
		return nil, err
	}
	if m.PDU, err = decodePDU(ptag, pc); err != nil {
		return nil, err
	}
	return m, nil
}

// IsReportFor reports whether the message is a Report PDU carrying the
// given usmStats counter, as used during engine discovery.
func (m *Message) IsReportFor(counter OID) bool {
	if m.PDU == nil || m.PDU.Type != PDUReport {
		return false
	}
	for _, vb := range m.PDU.Varbinds {
		if vb.OID.Equal(counter) {
			return true
		}
	}
	return false
}
