package snmp4go

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Target describes an SNMP entity to talk to, and how.
type Target struct {
	Network   string // "udp" (default) or "tcp"; udp4/udp6/tcp4/tcp6 also work
	Address   string // host:port, e.g. "192.0.2.1:161"
	Version   Version
	Community string // v1/v2c
	User      *User  // v3

	ContextName string        // v3, usually empty
	Timeout     time.Duration // per attempt; default 2s
	// Retries is the number of additional attempts after the first.
	// The zero value means the default of 1; set NoRetry to disable
	// retries explicitly.
	Retries int
	NoRetry bool

	// LocalEngineID is this sender's authoritative engine ID for
	// SNMPv3 traps, which are sender-authoritative (RFC 3414
	// section 3.1); informs and requests use the receiver's engine
	// ID, discovered automatically. If empty, one is generated per
	// Client. Set it (with LocalEngineBoots) for a stable identity
	// receivers can localise keys against.
	LocalEngineID    []byte
	LocalEngineBoots int32 // default 1
}

// Client is a manager session with one target. It is safe for
// concurrent use; requests are serialised per connection, which is
// the correct behaviour for TCP and avoids response-matching races
// on UDP. Create multiple clients for parallel polling.
type Client struct {
	target Target
	conn   net.Conn
	reader *bufio.Reader // TCP only

	mu       sync.Mutex
	reqID    atomic.Int32
	msgID    atomic.Int32
	engineID []byte
	boots    int32
	// Sender-authoritative identity for v3 traps.
	localEngineID []byte
	localBoots    int32
	localStarted  time.Time
	// engineTimeAtSync is the agent's engineTime when syncedAt was
	// recorded, so current engineTime can be extrapolated.
	engineTimeAtSync int32
	syncedAt         time.Time
}

// Dial connects to the target. For SNMPv3 it performs engine ID
// discovery and time synchronisation (RFC 3414 section 4) before
// returning, unless the user is nil (noAuthNoPriv with empty name is
// not useful, so a user is effectively required for v3).
func Dial(ctx context.Context, target Target) (*Client, error) {
	if target.Network == "" {
		target.Network = "udp"
	}
	if target.Timeout <= 0 {
		target.Timeout = 2 * time.Second
	}
	if target.Retries < 0 {
		target.Retries = 0
	}
	if target.Retries == 0 && !target.NoRetry {
		target.Retries = 1
	}
	if len(target.LocalEngineID) != 0 &&
		(len(target.LocalEngineID) < 5 || len(target.LocalEngineID) > 32) {
		return nil, fmt.Errorf("snmp4go: LocalEngineID length %d, want 5..32 octets",
			len(target.LocalEngineID))
	}
	if target.Version == Version3 && target.User != nil {
		if err := target.User.validate(); err != nil {
			return nil, err
		}
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, target.Network, target.Address)
	if err != nil {
		return nil, err
	}
	c := &Client{target: target, conn: conn, localStarted: time.Now()}
	c.localEngineID = target.LocalEngineID
	if len(c.localEngineID) == 0 {
		c.localEngineID = generateEngineID()
	}
	c.localBoots = target.LocalEngineBoots
	if c.localBoots <= 0 {
		c.localBoots = 1
	}
	if isTCP(target.Network) {
		c.reader = bufio.NewReader(conn)
	}
	var seed [4]byte
	_, _ = rand.Read(seed[:])
	c.reqID.Store(int32(binary.BigEndian.Uint32(seed[:]) & 0x7fffffff))
	c.msgID.Store(c.reqID.Load())
	if target.Version == Version3 {
		if err := c.discover(ctx); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return c, nil
}

func isTCP(network string) bool {
	return network == "tcp" || network == "tcp4" || network == "tcp6"
}

func (c *Client) Close() error { return c.conn.Close() }

// EngineID returns the discovered authoritative engine ID (v3).
func (c *Client) EngineID() []byte { return append([]byte(nil), c.engineID...) }

func (c *Client) engineTime() int32 {
	if c.syncedAt.IsZero() {
		return 0
	}
	return c.engineTimeAtSync + int32(time.Since(c.syncedAt).Seconds())
}

func (c *Client) syncEngine(msg *Message) {
	c.engineID = append([]byte(nil), msg.EngineID...)
	c.boots = msg.EngineBoots
	c.engineTimeAtSync = msg.EngineTime
	c.syncedAt = time.Now()
}

// discover learns the agent's engine ID, boots and time via a Report.
func (c *Client) discover(ctx context.Context) error {
	userName := ""
	if c.target.User != nil {
		userName = c.target.User.Name
	}
	msg := &Message{
		Version:       Version3,
		MsgID:         c.nextMsgID(),
		Reportable:    true,
		SecurityModel: SecurityModelUSM,
		UserName:      userName,
		PDU: &PDU{
			Type:      PDUGetRequest,
			RequestID: c.nextReqID(),
			Varbinds:  []Varbind{{OID: OIDSysUpTime.Append(0), Value: NullValue()}},
		},
	}
	resp, err := c.exchange(ctx, msg)
	if err != nil {
		return fmt.Errorf("snmp4go: engine discovery: %w", err)
	}
	if !resp.IsReportFor(OIDUsmUnknownEngineIDs) || len(resp.EngineID) == 0 {
		return errors.New("snmp4go: engine discovery: agent did not return an unknownEngineIDs Report")
	}
	c.syncEngine(resp)
	return nil
}

func (c *Client) nextReqID() int32 { return c.reqID.Add(1) }
func (c *Client) nextMsgID() int32 { return c.msgID.Add(1) }

// exchange sends one message and waits for its response, honouring
// timeout and retries. Report PDUs are returned to the caller.
func (c *Client) exchange(ctx context.Context, msg *Message) (*Message, error) {
	data, err := msg.Encode()
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt <= c.target.Retries; attempt++ {
		if err := c.conn.SetDeadline(time.Now().Add(c.target.Timeout)); err != nil {
			return nil, err
		}
		if _, err := c.conn.Write(data); err != nil {
			return nil, err
		}
		resp, err := c.readResponse(ctx, msg)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// readResponse waits for the response to req, ignoring unrelated or
// invalid datagrams until the attempt deadline. A response must match
// the request's version, community (v1/v2c), request-id and, for v3,
// msgID, security model, user name, security level (no downgrade),
// authoritative engine ID and context, so a spoofed or downgraded
// reply cannot be accepted. On TCP a framing/decode error is fatal
// (the stream cannot be resynchronised); validation mismatches are
// skipped as stale responses.
func (c *Client) readResponse(ctx context.Context, req *Message) (*Message, error) {
	users := map[string]*User{}
	if c.target.User != nil {
		users[c.target.User.Name] = c.target.User
	}
	for {
		var packet []byte
		if c.reader != nil {
			p, err := readBERMessage(c.reader, 65507)
			if err != nil {
				return nil, err
			}
			packet = p
		} else {
			buf := make([]byte, 65535)
			n, err := c.conn.Read(buf)
			if err != nil {
				return nil, err
			}
			packet = buf[:n]
		}
		msg, err := DecodeMessage(packet, users)
		if err != nil {
			if c.reader != nil {
				return nil, err
			}
			continue // junk datagram; keep waiting until deadline
		}
		if c.validResponse(req, msg) {
			return msg, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
}

func (c *Client) validResponse(req, msg *Message) bool {
	if msg.PDU == nil || msg.Version != c.target.Version {
		return false
	}
	if msg.PDU.Type != PDUResponse && msg.PDU.Type != PDUReport {
		return false
	}
	if req.PDU == nil || msg.PDU.RequestID != req.PDU.RequestID {
		return false
	}
	if c.target.Version != Version3 {
		return msg.Community == c.target.Community
	}
	if msg.MsgID != req.MsgID || msg.SecurityModel != SecurityModelUSM {
		return false
	}
	if c.target.User != nil && msg.UserName != c.target.User.Name {
		return false
	}
	// No security-level downgrade. Reports for authenticated
	// requests are sent at authNoPriv, so they need authentication
	// but not privacy; discovery Reports are noAuthNoPriv.
	reqLevel := NoAuthNoPriv
	if req.User != nil {
		reqLevel = req.User.Level()
	}
	if msg.PDU.Type == PDUReport {
		if reqLevel >= AuthNoPriv && len(c.engineID) != 0 && msg.Level < AuthNoPriv {
			return false
		}
	} else if msg.Level < reqLevel {
		return false
	}
	// Authoritative engine must be the discovered one, once known.
	// (Traps we send are sender-authoritative, but responses and
	// inform acknowledgements are receiver-authoritative.)
	if len(c.engineID) != 0 && !bytesEqual(msg.EngineID, c.engineID) {
		return false
	}
	if len(msg.ContextEngineID) != 0 && len(c.engineID) != 0 &&
		!bytesEqual(msg.ContextEngineID, c.engineID) {
		return false
	}
	if msg.PDU.Type == PDUResponse && msg.ContextName != c.target.ContextName {
		return false
	}
	return true
}

// send performs a request/response exchange, transparently handling
// Report PDUs that ask for engine resynchronisation (one retry).
func (c *Client) send(ctx context.Context, pdu *PDU) (*PDU, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		msg := &Message{
			Version:   c.target.Version,
			Community: c.target.Community,
			PDU:       pdu,
		}
		if c.target.Version == Version3 {
			msg.MsgID = c.nextMsgID()
			msg.Reportable = true
			msg.SecurityModel = SecurityModelUSM
			msg.EngineID = c.engineID
			msg.EngineBoots = c.boots
			msg.EngineTime = c.engineTime()
			msg.ContextEngineID = c.engineID
			msg.ContextName = c.target.ContextName
			msg.User = c.target.User
			if c.target.User != nil {
				msg.UserName = c.target.User.Name
			}
		}
		resp, err := c.exchange(ctx, msg)
		if err != nil {
			return nil, err
		}
		if resp.PDU.Type == PDUReport {
			if resp.IsReportFor(OIDUsmUnknownEngineIDs) ||
				resp.IsReportFor(OIDUsmNotInTimeWindows) {
				// Only these counters justify resynchronising
				// engine state from the Report, then retry once.
				c.syncEngine(resp)
				continue
			}
			return nil, fmt.Errorf("snmp4go: agent returned Report %v", resp.PDU.Varbinds)
		}
		if resp.PDU.ErrorStatus != ErrNoError {
			return resp.PDU, &PDUError{
				Status: resp.PDU.ErrorStatus,
				Index:  int(resp.PDU.ErrorIndex),
			}
		}
		return resp.PDU, nil
	}
	return nil, errors.New("snmp4go: engine resynchronisation failed")
}

func nullVarbinds(oids []OID) []Varbind {
	vbs := make([]Varbind, len(oids))
	for i, oid := range oids {
		vbs[i] = Varbind{OID: oid, Value: NullValue()}
	}
	return vbs
}

// Get retrieves exact instances.
func (c *Client) Get(ctx context.Context, oids ...OID) ([]Varbind, error) {
	pdu, err := c.send(ctx, &PDU{
		Type: PDUGetRequest, RequestID: c.nextReqID(), Varbinds: nullVarbinds(oids),
	})
	if err != nil {
		return nil, err
	}
	return pdu.Varbinds, nil
}

// GetNext retrieves the lexicographic successor of each OID.
func (c *Client) GetNext(ctx context.Context, oids ...OID) ([]Varbind, error) {
	pdu, err := c.send(ctx, &PDU{
		Type: PDUGetNextRequest, RequestID: c.nextReqID(), Varbinds: nullVarbinds(oids),
	})
	if err != nil {
		return nil, err
	}
	return pdu.Varbinds, nil
}

// GetBulk retrieves successors in bulk (v2c/v3 only).
func (c *Client) GetBulk(ctx context.Context, nonRepeaters, maxRepetitions int32, oids ...OID) ([]Varbind, error) {
	if c.target.Version == Version1 {
		return nil, errors.New("snmp4go: GETBULK is not available in SNMPv1")
	}
	if nonRepeaters < 0 || int(nonRepeaters) > len(oids) {
		return nil, fmt.Errorf("snmp4go: nonRepeaters %d out of range for %d OIDs", nonRepeaters, len(oids))
	}
	if maxRepetitions < 0 {
		return nil, fmt.Errorf("snmp4go: maxRepetitions %d is negative", maxRepetitions)
	}
	if maxRepetitions > 10000 {
		maxRepetitions = 10000
	}
	pdu, err := c.send(ctx, &PDU{
		Type:           PDUGetBulkRequest,
		RequestID:      c.nextReqID(),
		NonRepeaters:   nonRepeaters,
		MaxRepetitions: maxRepetitions,
		Varbinds:       nullVarbinds(oids),
	})
	if err != nil {
		return nil, err
	}
	return pdu.Varbinds, nil
}

// Set writes varbinds atomically (as far as the agent honours it).
func (c *Client) Set(ctx context.Context, varbinds ...Varbind) ([]Varbind, error) {
	if c.target.Version == Version1 {
		for _, vb := range varbinds {
			if vb.Value.Kind == KindCounter64 || vb.Value.Kind.IsException() {
				return nil, fmt.Errorf("snmp4go: %s values cannot be SET over SNMPv1", vb.Value.Kind)
			}
		}
	}
	pdu, err := c.send(ctx, &PDU{
		Type: PDUSetRequest, RequestID: c.nextReqID(), Varbinds: varbinds,
	})
	if err != nil {
		return nil, err
	}
	return pdu.Varbinds, nil
}

// WalkFn receives each varbind during a walk. Returning an error
// stops the walk.
type WalkFn func(vb Varbind) error

// Walk traverses the subtree under root with GETNEXT.
func (c *Client) Walk(ctx context.Context, root OID, fn WalkFn) error {
	cursor := root
	for {
		vbs, err := c.GetNext(ctx, cursor)
		if err != nil {
			return err
		}
		if len(vbs) == 0 {
			return nil
		}
		vb := vbs[0]
		if vb.Value.Kind.IsException() || !vb.OID.HasPrefix(root) {
			return nil
		}
		if vb.OID.Compare(cursor) <= 0 {
			return fmt.Errorf("snmp4go: walk made no progress at %s", vb.OID)
		}
		if err := fn(vb); err != nil {
			return err
		}
		cursor = vb.OID
	}
}

// WalkAll collects a whole subtree with GETNEXT.
func (c *Client) WalkAll(ctx context.Context, root OID) ([]Varbind, error) {
	var out []Varbind
	err := c.Walk(ctx, root, func(vb Varbind) error {
		out = append(out, vb)
		return nil
	})
	return out, err
}

// BulkWalk traverses the subtree under root with GETBULK.
func (c *Client) BulkWalk(ctx context.Context, root OID, maxRepetitions int32, fn WalkFn) error {
	if maxRepetitions <= 0 {
		maxRepetitions = 10
	}
	cursor := root
	for {
		vbs, err := c.GetBulk(ctx, 0, maxRepetitions, cursor)
		if err != nil {
			return err
		}
		if len(vbs) == 0 {
			return nil
		}
		progressed := false
		for _, vb := range vbs {
			if vb.Value.Kind.IsException() || !vb.OID.HasPrefix(root) {
				return nil
			}
			if vb.OID.Compare(cursor) <= 0 {
				continue
			}
			if err := fn(vb); err != nil {
				return err
			}
			cursor = vb.OID
			progressed = true
		}
		if !progressed {
			return nil
		}
	}
}

// BulkWalkAll collects a whole subtree with GETBULK.
func (c *Client) BulkWalkAll(ctx context.Context, root OID) ([]Varbind, error) {
	var out []Varbind
	err := c.BulkWalk(ctx, root, 25, func(vb Varbind) error {
		out = append(out, vb)
		return nil
	})
	return out, err
}

// SendTrap sends an unconfirmed notification. For v2c/v3 the
// sysUpTime.0 and snmpTrapOID.0 varbinds are prepended automatically
// (RFC 3416 section 4.2.6); uptimeTicks should be the sender's
// sysUpTime. For v1 a Trap-PDU is built from enterprise/generic/
// specific.
func (c *Client) SendTrap(ctx context.Context, uptimeTicks uint32, trapOID OID, varbinds ...Varbind) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	msg, err := c.notificationMessage(PDUTrapV2, uptimeTicks, trapOID, varbinds)
	if err != nil {
		return err
	}
	data, err := msg.Encode()
	if err != nil {
		return err
	}
	c.conn.SetWriteDeadline(time.Now().Add(c.target.Timeout))
	defer c.conn.SetWriteDeadline(time.Time{})
	_, err = c.conn.Write(data)
	return err
}

// SendInform sends a confirmed notification and waits for the
// receiver's Response. SNMPv1 has no inform operation, so it returns
// an error immediately rather than sending a trap and waiting for an
// acknowledgement that can never arrive.
func (c *Client) SendInform(ctx context.Context, uptimeTicks uint32, trapOID OID, varbinds ...Varbind) error {
	if c.target.Version == Version1 {
		return errors.New("snmp4go: INFORM is not available in SNMPv1")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	msg, err := c.notificationMessage(PDUInformRequest, uptimeTicks, trapOID, varbinds)
	if err != nil {
		return err
	}
	resp, err := c.exchange(ctx, msg)
	if err != nil {
		return err
	}
	if resp.PDU.Type == PDUReport {
		return fmt.Errorf("snmp4go: inform rejected with Report %v", resp.PDU.Varbinds)
	}
	if resp.PDU.ErrorStatus != ErrNoError {
		return &PDUError{Status: resp.PDU.ErrorStatus, Index: int(resp.PDU.ErrorIndex)}
	}
	return nil
}

func (c *Client) notificationMessage(kind PDUType, uptimeTicks uint32, trapOID OID, varbinds []Varbind) (*Message, error) {
	msg := &Message{Version: c.target.Version, Community: c.target.Community}
	if c.target.Version == Version1 {
		// Map well-known trap OIDs onto generic trap codes.
		generic, specific := int32(6), int32(0)
		enterprise := trapOID
		switch {
		case trapOID.Equal(OIDColdStart):
			generic, enterprise = 0, MustOID("1.3.6.1.6.3.1.1.5")
		case trapOID.Equal(OIDWarmStart):
			generic, enterprise = 1, MustOID("1.3.6.1.6.3.1.1.5")
		case trapOID.Equal(OIDLinkDown):
			generic, enterprise = 2, MustOID("1.3.6.1.6.3.1.1.5")
		case trapOID.Equal(OIDLinkUp):
			generic, enterprise = 3, MustOID("1.3.6.1.6.3.1.1.5")
		case trapOID.Equal(OIDAuthFailure):
			generic, enterprise = 4, MustOID("1.3.6.1.6.3.1.1.5")
		case trapOID.Equal(MustOID("1.3.6.1.6.3.1.1.5.6")): // egpNeighborLoss
			generic, enterprise = 5, MustOID("1.3.6.1.6.3.1.1.5")
		default:
			// Enterprise-specific trap E.0.n (RFC 3584 section 3.2).
			if n := len(trapOID); n >= 2 && trapOID[n-2] == 0 {
				enterprise = trapOID[:n-2].Clone()
				specific = int32(trapOID[n-1])
			}
		}
		msg.PDU = &PDU{
			Type:         PDUTrapV1,
			Enterprise:   enterprise,
			GenericTrap:  generic,
			SpecificTrap: specific,
			Timestamp:    uptimeTicks,
			Varbinds:     varbinds,
		}
		if local, ok := c.conn.LocalAddr().(*net.TCPAddr); ok {
			msg.PDU.AgentAddr = local.AddrPort().Addr()
		} else if local, ok := c.conn.LocalAddr().(*net.UDPAddr); ok {
			msg.PDU.AgentAddr = local.AddrPort().Addr()
		}
		return msg, nil
	}
	vbs := []Varbind{
		{OID: OIDSysUpTime.Append(0), Value: TimeTicksValue(uptimeTicks)},
		{OID: OIDSnmpTrapOID, Value: OIDValue(trapOID)},
	}
	if !trapOID.HasPrefix(MustOID("1.3.6.1.6.3.1.1.5")) {
		// Enterprise trap: identify the enterprise (RFC 3416 4.2.6).
		enterprise := trapOID.Parent()
		if n := len(trapOID); n >= 2 && trapOID[n-2] == 0 {
			enterprise = trapOID[:n-2].Clone()
		}
		vbs = append(vbs, Varbind{OID: OIDSnmpTrapEnterprise, Value: OIDValue(enterprise)})
	}
	vbs = append(vbs, varbinds...)
	msg.PDU = &PDU{Type: kind, RequestID: c.nextReqID(), Varbinds: vbs}
	if c.target.Version == Version3 {
		msg.MsgID = c.nextMsgID()
		msg.Reportable = kind == PDUInformRequest
		msg.SecurityModel = SecurityModelUSM
		if kind == PDUTrapV2 {
			// Traps are sender-authoritative (RFC 3414 section
			// 3.1): stamp our own engine identity, not the
			// receiver's discovered one.
			msg.EngineID = c.localEngineID
			msg.EngineBoots = c.localBoots
			msg.EngineTime = int32(time.Since(c.localStarted).Seconds())
			msg.ContextEngineID = c.localEngineID
		} else {
			// Informs are receiver-authoritative.
			msg.EngineID = c.engineID
			msg.EngineBoots = c.boots
			msg.EngineTime = c.engineTime()
			msg.ContextEngineID = c.engineID
		}
		msg.ContextName = c.target.ContextName
		msg.User = c.target.User
		if c.target.User != nil {
			msg.UserName = c.target.User.Name
		}
	}
	return msg, nil
}

// Notify sends a trap (or inform, if inform is true) from this agent
// to a manager target, using the agent's sysUpTime.
func (a *Agent) Notify(ctx context.Context, target Target, trapOID OID, inform bool, varbinds ...Varbind) error {
	if !inform && len(target.LocalEngineID) == 0 {
		// v3 traps carry the sending agent's engine identity.
		target.LocalEngineID = a.EngineID()
		target.LocalEngineBoots = a.boots
	}
	client, err := Dial(ctx, target)
	if err != nil {
		return err
	}
	defer client.Close()
	if inform {
		return client.SendInform(ctx, a.UpTimeTicks(), trapOID, varbinds...)
	}
	return client.SendTrap(ctx, a.UpTimeTicks(), trapOID, varbinds...)
}

// NotificationHandler receives decoded traps and informs.
type NotificationHandler func(ctx context.Context, msg *Message, source net.Addr)

// ListenNotifications receives traps/informs on a UDP address until
// ctx is cancelled, acknowledging informs. users supplies USM users
// for decoding v3 notifications (may be nil for v1/v2c only).
func ListenNotifications(ctx context.Context, network, addr string, users map[string]*User, handler NotificationHandler) error {
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		return err
	}
	return ServeNotifications(ctx, pc, users, handler)
}

// ServeNotifications is ListenNotifications over an existing socket.
func ServeNotifications(ctx context.Context, pc net.PacketConn, users map[string]*User, handler NotificationHandler) error {
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, source, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		packet := append([]byte(nil), buf[:n]...)
		go func() {
			msg, err := DecodeMessage(packet, users)
			if err != nil || msg.PDU == nil {
				return
			}
			handler(ctx, msg, source)
			if msg.PDU.Type == PDUInformRequest {
				resp := &Message{
					Version:   msg.Version,
					Community: msg.Community,
					PDU: &PDU{
						Type:      PDUResponse,
						RequestID: msg.PDU.RequestID,
						Varbinds:  msg.PDU.Varbinds,
					},
				}
				if msg.Version == Version3 {
					resp.MsgID = msg.MsgID
					resp.SecurityModel = SecurityModelUSM
					resp.EngineID = msg.EngineID
					resp.EngineBoots = msg.EngineBoots
					resp.EngineTime = msg.EngineTime
					resp.UserName = msg.UserName
					resp.ContextEngineID = msg.ContextEngineID
					resp.ContextName = msg.ContextName
					resp.User = msg.User
				}
				if data, err := resp.Encode(); err == nil {
					pc.WriteTo(data, source)
				}
			}
		}()
	}
}
