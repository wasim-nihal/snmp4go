package snmp4go

import (
	"fmt"
	"net/netip"
)

// Kind identifies an SMI value type (RFC 2578 section 7.1) or one of
// the SNMPv2 exception values (RFC 3416 section 3).
type Kind uint8

const (
	KindNull Kind = iota
	KindInteger32
	KindOctetString
	KindOID
	KindIPAddress
	KindCounter32
	KindGauge32 // also Unsigned32
	KindTimeTicks
	KindOpaque
	KindCounter64
	KindNoSuchObject
	KindNoSuchInstance
	KindEndOfMibView
)

func (k Kind) String() string {
	switch k {
	case KindNull:
		return "NULL"
	case KindInteger32:
		return "Integer32"
	case KindOctetString:
		return "OctetString"
	case KindOID:
		return "ObjectIdentifier"
	case KindIPAddress:
		return "IpAddress"
	case KindCounter32:
		return "Counter32"
	case KindGauge32:
		return "Gauge32"
	case KindTimeTicks:
		return "TimeTicks"
	case KindOpaque:
		return "Opaque"
	case KindCounter64:
		return "Counter64"
	case KindNoSuchObject:
		return "noSuchObject"
	case KindNoSuchInstance:
		return "noSuchInstance"
	case KindEndOfMibView:
		return "endOfMibView"
	default:
		return fmt.Sprintf("Kind(%d)", uint8(k))
	}
}

// IsException reports whether the kind is an SNMPv2 exception value.
func (k Kind) IsException() bool {
	return k == KindNoSuchObject || k == KindNoSuchInstance || k == KindEndOfMibView
}

// Value is a typed SMI value. Use the constructors; read it back with
// the accessor matching its Kind.
type Value struct {
	Kind  Kind
	Int   int32  // Integer32
	Uint  uint64 // Counter32, Gauge32, TimeTicks, Counter64
	Bytes []byte // OctetString, Opaque
	OID   OID    // ObjectIdentifier
	IP    netip.Addr
}

func NullValue() Value             { return Value{Kind: KindNull} }
func Integer32Value(v int32) Value { return Value{Kind: KindInteger32, Int: v} }
func OctetStringValue(b []byte) Value {
	return Value{Kind: KindOctetString, Bytes: append([]byte(nil), b...)}
}
func StringValue(s string) Value         { return OctetStringValue([]byte(s)) }
func OIDValue(o OID) Value               { return Value{Kind: KindOID, OID: o.Clone()} }
func IPAddressValue(ip netip.Addr) Value { return Value{Kind: KindIPAddress, IP: ip} }
func Counter32Value(v uint32) Value      { return Value{Kind: KindCounter32, Uint: uint64(v)} }
func Gauge32Value(v uint32) Value        { return Value{Kind: KindGauge32, Uint: uint64(v)} }
func Unsigned32Value(v uint32) Value     { return Gauge32Value(v) }
func TimeTicksValue(v uint32) Value      { return Value{Kind: KindTimeTicks, Uint: uint64(v)} }
func OpaqueValue(b []byte) Value         { return Value{Kind: KindOpaque, Bytes: append([]byte(nil), b...)} }
func Counter64Value(v uint64) Value      { return Value{Kind: KindCounter64, Uint: v} }
func NoSuchObjectValue() Value           { return Value{Kind: KindNoSuchObject} }
func NoSuchInstanceValue() Value         { return Value{Kind: KindNoSuchInstance} }
func EndOfMibViewValue() Value           { return Value{Kind: KindEndOfMibView} }

func (v Value) String() string {
	switch v.Kind {
	case KindInteger32:
		return fmt.Sprintf("%d", v.Int)
	case KindOctetString:
		return fmt.Sprintf("%q", string(v.Bytes))
	case KindOID:
		return v.OID.String()
	case KindIPAddress:
		return v.IP.String()
	case KindCounter32, KindGauge32, KindTimeTicks, KindCounter64:
		return fmt.Sprintf("%d", v.Uint)
	case KindOpaque:
		return fmt.Sprintf("%x", v.Bytes)
	default:
		return v.Kind.String()
	}
}

// Varbind pairs an OID with a value. In requests the value is usually
// NULL; in responses it carries the retrieved or exception value.
type Varbind struct {
	OID   OID
	Value Value
}

func (vb Varbind) String() string {
	return fmt.Sprintf("%s = %s: %s", vb.OID, vb.Value.Kind, vb.Value)
}

// ErrorStatus is the PDU error-status field (RFC 3416 section 3).
type ErrorStatus int32

const (
	ErrNoError             ErrorStatus = 0
	ErrTooBig              ErrorStatus = 1
	ErrNoSuchName          ErrorStatus = 2
	ErrBadValue            ErrorStatus = 3
	ErrReadOnly            ErrorStatus = 4
	ErrGenErr              ErrorStatus = 5
	ErrNoAccess            ErrorStatus = 6
	ErrWrongType           ErrorStatus = 7
	ErrWrongLength         ErrorStatus = 8
	ErrWrongEncoding       ErrorStatus = 9
	ErrWrongValue          ErrorStatus = 10
	ErrNoCreation          ErrorStatus = 11
	ErrInconsistentValue   ErrorStatus = 12
	ErrResourceUnavailable ErrorStatus = 13
	ErrCommitFailed        ErrorStatus = 14
	ErrUndoFailed          ErrorStatus = 15
	ErrAuthorizationError  ErrorStatus = 16
	ErrNotWritable         ErrorStatus = 17
	ErrInconsistentName    ErrorStatus = 18
)

func (e ErrorStatus) String() string {
	names := [...]string{
		"noError", "tooBig", "noSuchName", "badValue", "readOnly",
		"genErr", "noAccess", "wrongType", "wrongLength", "wrongEncoding",
		"wrongValue", "noCreation", "inconsistentValue",
		"resourceUnavailable", "commitFailed", "undoFailed",
		"authorizationError", "notWritable", "inconsistentName",
	}
	if e >= 0 && int(e) < len(names) {
		return names[e]
	}
	return fmt.Sprintf("errorStatus(%d)", int32(e))
}

// PDUError is returned by manager calls when the agent replies with a
// non-zero error-status. Index is the 1-based varbind index, or 0.
type PDUError struct {
	Status ErrorStatus
	Index  int
}

func (e *PDUError) Error() string {
	if e.Index > 0 {
		return fmt.Sprintf("snmp4go: agent returned %s at varbind %d", e.Status, e.Index)
	}
	return fmt.Sprintf("snmp4go: agent returned %s", e.Status)
}
