package snmp4go

import (
	"fmt"
	"net/netip"
)

// Version is the SNMP protocol version. The wire values are those of
// RFC 3416 / RFC 3412: v1 = 0, v2c = 1, v3 = 3.
type Version int32

const (
	Version1  Version = 0
	Version2c Version = 1
	Version3  Version = 3
)

func (v Version) String() string {
	switch v {
	case Version1:
		return "SNMPv1"
	case Version2c:
		return "SNMPv2c"
	case Version3:
		return "SNMPv3"
	default:
		return fmt.Sprintf("Version(%d)", int32(v))
	}
}

// PDUType is the context-specific tag of a protocol data unit
// (RFC 3416 section 3, RFC 1157 section 4.1).
type PDUType byte

const (
	PDUGetRequest     PDUType = 0xa0
	PDUGetNextRequest PDUType = 0xa1
	PDUResponse       PDUType = 0xa2
	PDUSetRequest     PDUType = 0xa3
	PDUTrapV1         PDUType = 0xa4
	PDUGetBulkRequest PDUType = 0xa5
	PDUInformRequest  PDUType = 0xa6
	PDUTrapV2         PDUType = 0xa7
	PDUReport         PDUType = 0xa8
)

func (t PDUType) String() string {
	switch t {
	case PDUGetRequest:
		return "GetRequest"
	case PDUGetNextRequest:
		return "GetNextRequest"
	case PDUResponse:
		return "Response"
	case PDUSetRequest:
		return "SetRequest"
	case PDUTrapV1:
		return "TrapV1"
	case PDUGetBulkRequest:
		return "GetBulkRequest"
	case PDUInformRequest:
		return "InformRequest"
	case PDUTrapV2:
		return "TrapV2"
	case PDUReport:
		return "Report"
	default:
		return fmt.Sprintf("PDUType(0x%02x)", byte(t))
	}
}

// PDU is a protocol data unit. For GetBulk requests, NonRepeaters and
// MaxRepetitions occupy the error-status/error-index positions on the
// wire (RFC 3416 section 4.2.3). The TrapV1 fields are only used when
// Type is PDUTrapV1 (RFC 1157 section 4.1.6).
type PDU struct {
	Type           PDUType
	RequestID      int32
	ErrorStatus    ErrorStatus
	ErrorIndex     int32
	NonRepeaters   int32
	MaxRepetitions int32
	Varbinds       []Varbind

	// SNMPv1 trap fields.
	Enterprise   OID
	AgentAddr    netip.Addr
	GenericTrap  int32
	SpecificTrap int32
	Timestamp    uint32
}

func (p *PDU) encode() ([]byte, error) {
	var body []byte
	var err error
	if p.Type == PDUTrapV1 {
		body = appendOID(body, p.Enterprise)
		ip := p.AgentAddr.As4()
		body = appendTLV(body, tagIPAddress, ip[:])
		body = appendInteger(body, int64(p.GenericTrap))
		body = appendInteger(body, int64(p.SpecificTrap))
		body = appendUnsigned(body, tagTimeTicks, uint64(p.Timestamp))
	} else {
		body = appendInteger(body, int64(p.RequestID))
		if p.Type == PDUGetBulkRequest {
			body = appendInteger(body, int64(p.NonRepeaters))
			body = appendInteger(body, int64(p.MaxRepetitions))
		} else {
			body = appendInteger(body, int64(p.ErrorStatus))
			body = appendInteger(body, int64(p.ErrorIndex))
		}
	}
	var vbl []byte
	for _, vb := range p.Varbinds {
		var one []byte
		one = appendOID(one, vb.OID)
		one, err = encodeValue(one, vb.Value)
		if err != nil {
			return nil, err
		}
		vbl = appendTLV(vbl, tagSequence, one)
	}
	body = appendTLV(body, tagSequence, vbl)
	return appendTLV(nil, byte(p.Type), body), nil
}

func decodePDU(tag byte, content []byte) (*PDU, error) {
	p := &PDU{Type: PDUType(tag)}
	d := &decoder{buf: content}
	readInt := func() (int64, error) {
		c, err := d.expect(tagInteger)
		if err != nil {
			return 0, err
		}
		return decodeSigned(c)
	}
	if p.Type == PDUTrapV1 {
		c, err := d.expect(tagOID)
		if err != nil {
			return nil, err
		}
		if p.Enterprise, err = decodeOIDContent(c); err != nil {
			return nil, err
		}
		c, err = d.expect(tagIPAddress)
		if err != nil {
			return nil, err
		}
		if len(c) != 4 {
			return nil, fmt.Errorf("snmp4go: trap agent-addr length %d", len(c))
		}
		p.AgentAddr = netip.AddrFrom4([4]byte(c))
		if p.GenericTrap, err = int32Of(readInt); err != nil {
			return nil, err
		}
		if p.SpecificTrap, err = int32Of(readInt); err != nil {
			return nil, err
		}
		c, err = d.expect(tagTimeTicks)
		if err != nil {
			return nil, err
		}
		ts, err := decodeUnsigned(c)
		if err != nil {
			return nil, err
		}
		p.Timestamp = uint32(ts)
	} else {
		var err error
		if p.RequestID, err = int32Of(readInt); err != nil {
			return nil, err
		}
		a, err := readInt()
		if err != nil {
			return nil, err
		}
		b, err := readInt()
		if err != nil {
			return nil, err
		}
		if p.Type == PDUGetBulkRequest {
			p.NonRepeaters, p.MaxRepetitions = int32(a), int32(b)
		} else {
			p.ErrorStatus, p.ErrorIndex = ErrorStatus(a), int32(b)
		}
	}
	vbl, err := d.expect(tagSequence)
	if err != nil {
		return nil, err
	}
	if !d.done() {
		return nil, fmt.Errorf("snmp4go: trailing bytes in PDU")
	}
	vd := &decoder{buf: vbl}
	for !vd.done() {
		one, err := vd.expect(tagSequence)
		if err != nil {
			return nil, err
		}
		od := &decoder{buf: one}
		oc, err := od.expect(tagOID)
		if err != nil {
			return nil, err
		}
		oid, err := decodeOIDContent(oc)
		if err != nil {
			return nil, err
		}
		vtag, vc, err := od.readTLV()
		if err != nil {
			return nil, err
		}
		val, err := decodeValue(vtag, vc)
		if err != nil {
			return nil, err
		}
		if !od.done() {
			return nil, fmt.Errorf("snmp4go: trailing bytes in varbind")
		}
		p.Varbinds = append(p.Varbinds, Varbind{OID: oid, Value: val})
	}
	return p, nil
}

func int32Of(read func() (int64, error)) (int32, error) {
	n, err := read()
	return int32(n), err
}
