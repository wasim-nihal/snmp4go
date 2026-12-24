package snmp4go

import (
	"fmt"
	"strconv"
	"strings"
)

// OID is an SNMP object identifier: a sequence of sub-identifiers.
// The zero value is the empty OID. OIDs are treated as immutable;
// methods that extend an OID return a new slice.
type OID []uint32

// ParseOID parses a dotted-decimal OID such as "1.3.6.1.2.1.1.1.0".
// A leading dot is accepted.
func ParseOID(s string) (OID, error) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "."))
	if s == "" {
		return nil, fmt.Errorf("snmp4go: empty OID")
	}
	parts := strings.Split(s, ".")
	oid := make(OID, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("snmp4go: invalid OID %q: %w", s, err)
		}
		oid[i] = uint32(n)
	}
	if err := oid.Validate(); err != nil {
		return nil, err
	}
	return oid, nil
}

// MustOID is like ParseOID but panics on error. It is intended for
// package-level constants in MIB definitions.
func MustOID(s string) OID {
	oid, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return oid
}

// Validate checks the SMI constraints on the first two arcs:
// the first arc is 0, 1 or 2, and when it is 0 or 1 the second arc
// must be below 40 (RFC 2578 section 3.5).
func (o OID) Validate() error {
	if len(o) < 2 {
		return fmt.Errorf("snmp4go: OID %v has fewer than two arcs", []uint32(o))
	}
	if o[0] > 2 {
		return fmt.Errorf("snmp4go: OID %s: first arc %d > 2", o, o[0])
	}
	if o[0] < 2 && o[1] >= 40 {
		return fmt.Errorf("snmp4go: OID %s: second arc %d >= 40", o, o[1])
	}
	return nil
}

func (o OID) String() string {
	if len(o) == 0 {
		return ""
	}
	var b strings.Builder
	for i, arc := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(arc), 10))
	}
	return b.String()
}

// Clone returns an independent copy of the OID.
func (o OID) Clone() OID {
	if o == nil {
		return nil
	}
	c := make(OID, len(o))
	copy(c, o)
	return c
}

// Append returns a new OID with arcs appended.
func (o OID) Append(arcs ...uint32) OID {
	c := make(OID, len(o)+len(arcs))
	copy(c, o)
	copy(c[len(o):], arcs)
	return c
}

// Equal reports whether two OIDs are identical.
func (o OID) Equal(other OID) bool { return o.Compare(other) == 0 }

// Compare orders OIDs lexicographically, arc by arc, which is the
// ordering GETNEXT and GETBULK traverse (RFC 3416 section 4.2.2).
// A prefix OID sorts before any OID that extends it.
func (o OID) Compare(other OID) int {
	n := min(len(o), len(other))
	for i := 0; i < n; i++ {
		if o[i] != other[i] {
			if o[i] < other[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(o) < len(other):
		return -1
	case len(o) > len(other):
		return 1
	default:
		return 0
	}
}

// HasPrefix reports whether o begins with prefix.
func (o OID) HasPrefix(prefix OID) bool {
	if len(prefix) > len(o) {
		return false
	}
	for i, arc := range prefix {
		if o[i] != arc {
			return false
		}
	}
	return true
}

// Parent returns the OID without its last arc, or nil for a short OID.
func (o OID) Parent() OID {
	if len(o) == 0 {
		return nil
	}
	return o[:len(o)-1].Clone()
}

// Common system-group and framework OIDs.
var (
	OIDMIB2               = MustOID("1.3.6.1.2.1")
	OIDSystem             = MustOID("1.3.6.1.2.1.1")
	OIDSysDescr           = MustOID("1.3.6.1.2.1.1.1")
	OIDSysObjectID        = MustOID("1.3.6.1.2.1.1.2")
	OIDSysUpTime          = MustOID("1.3.6.1.2.1.1.3")
	OIDSysContact         = MustOID("1.3.6.1.2.1.1.4")
	OIDSysName            = MustOID("1.3.6.1.2.1.1.5")
	OIDSysLocation        = MustOID("1.3.6.1.2.1.1.6")
	OIDSysServices        = MustOID("1.3.6.1.2.1.1.7")
	OIDSnmpTrapOID        = MustOID("1.3.6.1.6.3.1.1.4.1.0")
	OIDSnmpTrapEnterprise = MustOID("1.3.6.1.6.3.1.1.4.3.0")
	OIDColdStart          = MustOID("1.3.6.1.6.3.1.1.5.1")
	OIDWarmStart          = MustOID("1.3.6.1.6.3.1.1.5.2")
	OIDLinkDown           = MustOID("1.3.6.1.6.3.1.1.5.3")
	OIDLinkUp             = MustOID("1.3.6.1.6.3.1.1.5.4")
	OIDAuthFailure        = MustOID("1.3.6.1.6.3.1.1.5.5")
	OIDSnmpEngineID       = MustOID("1.3.6.1.6.3.10.2.1.1")
)
