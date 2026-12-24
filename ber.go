package snmp4go

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
)

// ASN.1 BER tags used by SNMP (RFC 2578 section 7, RFC 3416 section 3).
const (
	tagInteger        = 0x02
	tagOctetString    = 0x04
	tagNull           = 0x05
	tagOID            = 0x06
	tagSequence       = 0x30
	tagIPAddress      = 0x40
	tagCounter32      = 0x41
	tagGauge32        = 0x42
	tagTimeTicks      = 0x43
	tagOpaque         = 0x44
	tagCounter64      = 0x46
	tagNoSuchObject   = 0x80
	tagNoSuchInstance = 0x81
	tagEndOfMibView   = 0x82
)

var errTruncated = errors.New("snmp4go: truncated BER encoding")

// appendTLV appends a tag/length/value triple. SNMP uses definite-form
// lengths only; indefinite form is rejected on decode.
func appendTLV(dst []byte, tag byte, content []byte) []byte {
	dst = append(dst, tag)
	dst = appendLength(dst, len(content))
	return append(dst, content...)
}

func appendLength(dst []byte, n int) []byte {
	if n < 128 {
		return append(dst, byte(n))
	}
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], uint32(n))
	i := 0
	for i < 3 && tmp[i] == 0 {
		i++
	}
	dst = append(dst, 0x80|byte(4-i))
	return append(dst, tmp[i:]...)
}

// decoder walks a BER buffer. It is deliberately strict: trailing
// garbage, indefinite lengths and overlong length-of-length are errors,
// which matters because agents parse untrusted network input.
type decoder struct {
	buf []byte
	off int
	// contentOff is the offset in buf where the content of the most
	// recently read TLV begins. Message decoding uses it to locate
	// the USM authentication parameters for MAC verification.
	contentOff int
}

func (d *decoder) remaining() int { return len(d.buf) - d.off }
func (d *decoder) done() bool     { return d.off >= len(d.buf) }

// readTLV returns the tag and content bytes of the next value.
func (d *decoder) readTLV() (tag byte, content []byte, err error) {
	if d.remaining() < 2 {
		return 0, nil, errTruncated
	}
	tag = d.buf[d.off]
	d.off++
	length, err := d.readLength()
	if err != nil {
		return 0, nil, err
	}
	if length > d.remaining() {
		return 0, nil, errTruncated
	}
	d.contentOff = d.off
	content = d.buf[d.off : d.off+length]
	d.off += length
	return tag, content, nil
}

func (d *decoder) readLength() (int, error) {
	if d.remaining() < 1 {
		return 0, errTruncated
	}
	b := d.buf[d.off]
	d.off++
	if b < 0x80 {
		return int(b), nil
	}
	n := int(b & 0x7f)
	if n == 0 {
		return 0, errors.New("snmp4go: indefinite BER length not allowed in SNMP")
	}
	if n > 4 || n > d.remaining() {
		return 0, errTruncated
	}
	length := 0
	for i := 0; i < n; i++ {
		length = length<<8 | int(d.buf[d.off+i])
	}
	d.off += n
	if length < 128 {
		return 0, errors.New("snmp4go: non-minimal BER length encoding")
	}
	return length, nil
}

// expect reads a TLV and checks its tag.
func (d *decoder) expect(want byte) ([]byte, error) {
	tag, content, err := d.readTLV()
	if err != nil {
		return nil, err
	}
	if tag != want {
		return nil, fmt.Errorf("snmp4go: expected BER tag 0x%02x, got 0x%02x", want, tag)
	}
	return content, nil
}

func appendInteger(dst []byte, v int64) []byte {
	return appendTLV(dst, tagInteger, encodeSigned(v))
}

func encodeSigned(v int64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(v))
	i := 0
	for i < 7 {
		// Drop a leading byte only if the sign bit is preserved.
		if tmp[i] == 0x00 && tmp[i+1]&0x80 == 0 {
			i++
		} else if tmp[i] == 0xff && tmp[i+1]&0x80 != 0 {
			i++
		} else {
			break
		}
	}
	return append([]byte(nil), tmp[i:]...)
}

func decodeSigned(content []byte) (int64, error) {
	if len(content) == 0 || len(content) > 8 {
		return 0, fmt.Errorf("snmp4go: invalid INTEGER length %d", len(content))
	}
	var v int64
	if content[0]&0x80 != 0 {
		v = -1
	}
	for _, b := range content {
		v = v<<8 | int64(b)
	}
	return v, nil
}

func appendUnsigned(dst []byte, tag byte, v uint64) []byte {
	return appendTLV(dst, tag, encodeUnsigned(v))
}

func encodeUnsigned(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	i := 0
	for i < 7 && tmp[i] == 0 {
		i++
	}
	out := tmp[i:]
	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return append([]byte(nil), out...)
}

func decodeUnsigned(content []byte) (uint64, error) {
	if len(content) == 0 || len(content) > 9 {
		return 0, fmt.Errorf("snmp4go: invalid unsigned length %d", len(content))
	}
	var v uint64
	for _, b := range content {
		v = v<<8 | uint64(b)
	}
	return v, nil
}

func appendOID(dst []byte, oid OID) []byte {
	return appendTLV(dst, tagOID, encodeOIDContent(oid))
}

func encodeOIDContent(oid OID) []byte {
	if len(oid) < 2 {
		return nil
	}
	out := encodeBase128(uint64(oid[0])*40 + uint64(oid[1]))
	for _, arc := range oid[2:] {
		out = append(out, encodeBase128(uint64(arc))...)
	}
	return out
}

func encodeBase128(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp [10]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte(v & 0x7f)
		v >>= 7
	}
	for j := i; j < len(tmp)-1; j++ {
		tmp[j] |= 0x80
	}
	return append([]byte(nil), tmp[i:]...)
}

func decodeOIDContent(content []byte) (OID, error) {
	if len(content) == 0 {
		return nil, errors.New("snmp4go: empty OID encoding")
	}
	var arcs []uint32
	i := 0
	for i < len(content) {
		var v uint64
		for {
			if i >= len(content) {
				return nil, errTruncated
			}
			b := content[i]
			i++
			if v > math.MaxUint32>>7 {
				return nil, errors.New("snmp4go: OID arc overflow")
			}
			v = v<<7 | uint64(b&0x7f)
			if b&0x80 == 0 {
				break
			}
		}
		if v > math.MaxUint32 {
			return nil, errors.New("snmp4go: OID arc overflow")
		}
		arcs = append(arcs, uint32(v))
	}
	first := arcs[0]
	var oid OID
	switch {
	case first < 40:
		oid = OID{0, first}
	case first < 80:
		oid = OID{1, first - 40}
	default:
		oid = OID{2, first - 80}
	}
	return append(oid, arcs[1:]...), nil
}

// encodeValue encodes an SMI value with its application tag.
func encodeValue(dst []byte, v Value) ([]byte, error) {
	switch v.Kind {
	case KindNull:
		return appendTLV(dst, tagNull, nil), nil
	case KindInteger32:
		return appendInteger(dst, int64(v.Int)), nil
	case KindOctetString:
		return appendTLV(dst, tagOctetString, v.Bytes), nil
	case KindOID:
		if err := v.OID.Validate(); err != nil {
			return nil, err
		}
		return appendOID(dst, v.OID), nil
	case KindIPAddress:
		b := v.IP.As4()
		if !v.IP.Is4() && !v.IP.Is4In6() {
			return nil, fmt.Errorf("snmp4go: IpAddress must be IPv4, got %s", v.IP)
		}
		return appendTLV(dst, tagIPAddress, b[:]), nil
	case KindCounter32:
		return appendUnsigned(dst, tagCounter32, v.Uint&0xffffffff), nil
	case KindGauge32:
		return appendUnsigned(dst, tagGauge32, v.Uint&0xffffffff), nil
	case KindTimeTicks:
		return appendUnsigned(dst, tagTimeTicks, v.Uint&0xffffffff), nil
	case KindOpaque:
		return appendTLV(dst, tagOpaque, v.Bytes), nil
	case KindCounter64:
		return appendUnsigned(dst, tagCounter64, v.Uint), nil
	case KindNoSuchObject:
		return appendTLV(dst, tagNoSuchObject, nil), nil
	case KindNoSuchInstance:
		return appendTLV(dst, tagNoSuchInstance, nil), nil
	case KindEndOfMibView:
		return appendTLV(dst, tagEndOfMibView, nil), nil
	default:
		return nil, fmt.Errorf("snmp4go: unknown value kind %d", uint8(v.Kind))
	}
}

func decodeValue(tag byte, content []byte) (Value, error) {
	switch tag {
	case tagNull:
		return NullValue(), nil
	case tagInteger:
		n, err := decodeSigned(content)
		if err != nil {
			return Value{}, err
		}
		if n < math.MinInt32 || n > math.MaxInt32 {
			return Value{}, fmt.Errorf("snmp4go: Integer32 out of range: %d", n)
		}
		return Integer32Value(int32(n)), nil
	case tagOctetString:
		return OctetStringValue(content), nil
	case tagOID:
		oid, err := decodeOIDContent(content)
		if err != nil {
			return Value{}, err
		}
		return OIDValue(oid), nil
	case tagIPAddress:
		if len(content) != 4 {
			return Value{}, fmt.Errorf("snmp4go: IpAddress length %d, want 4", len(content))
		}
		return IPAddressValue(netip.AddrFrom4([4]byte(content))), nil
	case tagCounter32, tagGauge32, tagTimeTicks, tagCounter64:
		n, err := decodeUnsigned(content)
		if err != nil {
			return Value{}, err
		}
		switch tag {
		case tagCounter32:
			return Counter32Value(uint32(n)), nil
		case tagGauge32:
			return Gauge32Value(uint32(n)), nil
		case tagTimeTicks:
			return TimeTicksValue(uint32(n)), nil
		default:
			return Counter64Value(n), nil
		}
	case tagOpaque:
		return OpaqueValue(content), nil
	case tagNoSuchObject:
		return NoSuchObjectValue(), nil
	case tagNoSuchInstance:
		return NoSuchInstanceValue(), nil
	case tagEndOfMibView:
		return EndOfMibViewValue(), nil
	default:
		return Value{}, fmt.Errorf("snmp4go: unsupported value tag 0x%02x", tag)
	}
}
