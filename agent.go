package snmp4go

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// RequestInfo describes who is asking, for access-control decisions.
type RequestInfo struct {
	Version      Version
	SecurityName string // community string or USM user name
	Level        SecurityLevel
	ContextName  string
	Source       net.Addr
}

// AccessControl decides whether a request may read or write an OID.
// It is the seam where full VACM (RFC 3415) lives; ViewAccess below
// is the built-in implementation. Custom implementations can consult
// any policy source.
type AccessControl interface {
	Allowed(ctx context.Context, req RequestInfo, oid OID, write bool) bool
}

// View is a set of included and excluded subtrees, as in VACM.
// The longest matching subtree decides; exclusion wins ties.
type View struct {
	// All includes the whole OID tree (subject to Excluded).
	// The zero View allows nothing, so a zero write policy is safe.
	All      bool
	Included []OID
	Excluded []OID
}

// Allows reports whether oid is in the view.
func (v View) Allows(oid OID) bool {
	bestLen := -1
	allowed := false
	consider := func(subtrees []OID, result bool) {
		for _, st := range subtrees {
			if oid.HasPrefix(st) && len(st) >= bestLen {
				if len(st) > bestLen || !result {
					bestLen = len(st)
					allowed = result
				}
			}
		}
	}
	included := v.Included
	if v.All {
		included = append([]OID{MustOID("1.3.6.1")}, included...)
	}
	consider(included, true)
	consider(v.Excluded, false)
	return allowed
}

// ViewPolicy pairs read and write views for one security name.
type ViewPolicy struct {
	Read  View
	Write View
}

// Community configures an SNMPv1/v2c community string.
type Community struct {
	Name   string
	Policy ViewPolicy
}

// SystemConfig populates the SNMPv2-MIB system group. Zero fields get
// sensible defaults; contact/name/location are read-write scalars the
// application can also update through the returned Agent.
type SystemConfig struct {
	Descr    string
	ObjectID OID
	Contact  string
	Name     string
	Location string
	Services int32
	Disable  bool // do not register the system group
}

// AgentConfig configures an Agent programmatically.
type AgentConfig struct {
	// EngineID is the authoritative SNMP engine ID for SNMPv3.
	// If empty, one is generated (enterprise 0, random suffix).
	EngineID    []byte
	EngineBoots int32 // default 1; persist and increment across restarts

	Communities []Community
	Users       []*User
	// UserPolicies maps USM user name to its views. The policy
	// applies only at the user's configured security level: a user
	// with authentication/privacy configured cannot be used at a
	// lower level (RFC 3415 section 4). Users without a policy get
	// read access to 1.3.6.1, excluding the credential-bearing
	// SNMP-COMMUNITY-MIB and SNMP-TARGET-MIB parameter tables, and
	// no write access.
	UserPolicies map[string]ViewPolicy

	// AccessControl, if set, overrides community/user view policies.
	AccessControl AccessControl

	// NotifyTargets are programmatic notification targets, exposed
	// through the TARGET/NOTIFICATION MIB tables and used by
	// NotifyConfigured.
	NotifyTargets []ConfiguredTarget

	// DisableFrameworkMIBs turns off the standard framework MIBs
	// (SNMPv2-MIB snmp group/sysORTable, FRAMEWORK, MPD, USM, VACM,
	// TARGET, NOTIFICATION and COMMUNITY MIBs), which are registered
	// by default.
	DisableFrameworkMIBs bool

	System SystemConfig

	// MaxMessageSize caps response size; default 65507.
	MaxMessageSize int
	// MaxConcurrentRequests bounds packet (UDP) request handling
	// goroutines; excess packets are dropped. Default 256.
	MaxConcurrentRequests int
	// MaxConnections bounds simultaneous stream (TCP) connections;
	// excess connections are closed. Default 128.
	MaxConnections int
	// ReadTimeout bounds idle time between messages on a stream
	// connection. Default 60s.
	ReadTimeout time.Duration
	// Logger, if set, receives one line per dropped/failed request.
	Logger func(format string, args ...any)
}

// Registry holds the managed objects of one context. It is safe for
// concurrent use and is the unit a future AgentX subagent registers
// subtrees into.
type Registry struct {
	mu      sync.RWMutex
	objects []ManagedObject
	cached  []scopedObject // sorted snapshot, rebuilt on Register
}

// scopedObject pairs a managed object with its scope, captured once
// at registration so request handling never re-derives it.
type scopedObject struct {
	scope OID
	obj   ManagedObject
}

func (r *Registry) Register(objects ...ManagedObject) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.objects = append(r.objects, objects...)
	r.cached = nil
}

// snapshot returns the registered objects, longest scope first so
// specific objects win over subtree handlers. The result is cached
// and shared; callers must not mutate it.
func (r *Registry) snapshot() []scopedObject {
	r.mu.RLock()
	cached := r.cached
	r.mu.RUnlock()
	if cached != nil {
		return cached
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached == nil {
		out := make([]scopedObject, len(r.objects))
		for i, obj := range r.objects {
			out[i] = scopedObject{scope: obj.Scope(), obj: obj}
		}
		sort.SliceStable(out, func(i, j int) bool {
			return len(out[i].scope) > len(out[j].scope)
		})
		r.cached = out
	}
	return r.cached
}

// Agent is an SNMP command responder and notification originator.
type Agent struct {
	cfg               AgentConfig
	engineID          []byte
	boots             int32
	startedAt         time.Time
	stateMu           sync.RWMutex // guards users, communities, framework state
	users             map[string]*User
	userPublic        map[string]string
	userStorage       map[string]int32
	commNames         map[string]*communityEntry // by community string
	communityRows     map[string]*communityEntry // by table index
	vacm              *vacmStore
	targets           *targetStore
	capabilities      []capability
	sysORLastChange   uint32
	enableAuthenTraps int32

	mu       sync.RWMutex
	contexts map[string]*Registry
	setMu    sync.Mutex // serialises SET transactions

	// stateVersion increments whenever framework state changes
	// (successful SET, capability registration); dynamic framework
	// tables cache against it.
	stateVersion atomic.Uint64

	statsMu sync.Mutex
	stats   map[string]uint32

	sysContact  *Scalar[string]
	sysName     *Scalar[string]
	sysLocation *Scalar[string]
}

func NewAgent(cfg AgentConfig) (*Agent, error) {
	a := &Agent{
		cfg:               cfg,
		boots:             cfg.EngineBoots,
		startedAt:         time.Now(),
		users:             make(map[string]*User),
		userPublic:        make(map[string]string),
		userStorage:       make(map[string]int32),
		commNames:         make(map[string]*communityEntry),
		communityRows:     make(map[string]*communityEntry),
		vacm:              newVacmStore(),
		targets:           newTargetStore(),
		enableAuthenTraps: 2,
		contexts:          map[string]*Registry{"": {}},
		stats:             make(map[string]uint32),
	}
	if a.boots <= 0 {
		a.boots = 1
	}
	if a.boots == 1<<31-1 {
		return nil, errors.New("snmp4go: EngineBoots must be less than 2^31-1 (RFC 3414 latch value)")
	}
	a.engineID = cfg.EngineID
	if len(a.engineID) == 0 {
		a.engineID = generateEngineID()
	} else if len(a.engineID) < 5 || len(a.engineID) > 32 {
		// SnmpEngineID is SIZE(5..32) (RFC 3411 section 5).
		return nil, fmt.Errorf("snmp4go: EngineID length %d, want 5..32 octets", len(a.engineID))
	}
	for _, u := range cfg.Users {
		if u == nil {
			return nil, errors.New("snmp4go: nil user in AgentConfig.Users")
		}
		if err := u.validate(); err != nil {
			return nil, err
		}
		if _, dup := a.users[u.Name]; dup {
			return nil, fmt.Errorf("snmp4go: duplicate USM user %q", u.Name)
		}
		a.users[u.Name] = u
		policy, ok := cfg.UserPolicies[u.Name]
		if !ok {
			policy = ViewPolicy{Read: defaultReadView()}
		}
		// Access is granted only at the user's configured security
		// level. Granting lower levels would let anyone who knows
		// the user name impersonate the user without credentials.
		a.vacm.addPolicy("user-"+u.Name, []int32{SecurityModelUSM}, u.Name,
			[]SecurityLevel{u.Level()}, policy)
	}
	for name := range cfg.UserPolicies {
		if _, ok := a.users[name]; !ok {
			return nil, fmt.Errorf("snmp4go: UserPolicies entry for unknown user %q", name)
		}
	}
	for _, c := range cfg.Communities {
		if c.Name == "" {
			return nil, errors.New("snmp4go: community name is empty")
		}
		if _, dup := a.commNames[c.Name]; dup {
			return nil, fmt.Errorf("snmp4go: duplicate community %q", c.Name)
		}
		entry := &communityEntry{
			index: c.Name, name: c.Name, securityName: c.Name,
			storage: StorageNonVolatile, policy: c.Policy,
		}
		a.commNames[c.Name] = entry
		a.communityRows[c.Name] = entry
		a.vacm.addPolicy("community-"+c.Name,
			[]int32{SecurityModelSNMPv1, SecurityModelSNMPv2c}, c.Name,
			[]SecurityLevel{NoAuthNoPriv}, c.Policy)
	}
	for _, t := range cfg.NotifyTargets {
		level := NoAuthNoPriv
		if t.Version == Version3 {
			u := a.users[t.UserName]
			if u == nil {
				return nil, fmt.Errorf("snmp4go: notify target %q: unknown USM user %q", t.Name, t.UserName)
			}
			level = u.Level()
		}
		a.targets.addConfigured(t, level)
	}
	if !cfg.System.Disable {
		a.registerSystemGroup(cfg.System)
	}
	if !cfg.DisableFrameworkMIBs {
		a.registerFrameworkMIBs()
	}
	return a, nil
}

func generateEngineID() []byte {
	// RFC 3411 section 5: enterprise number with high bit set, then a
	// format octet and unique suffix. Enterprise 0 = unassigned;
	// production agents should configure a real enterprise ID.
	id := []byte{0x80, 0x00, 0x00, 0x00, 0x05}
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	return append(id, suffix...)
}

// defaultReadView is the read view for users without an explicit
// policy: the whole tree except subtrees that disclose credentials
// (community strings, target security names). Explicit View{All:true}
// policies still include them; scope those deliberately.
func defaultReadView() View {
	return View{All: true, Excluded: []OID{
		MustOID("1.3.6.1.6.3.18"),     // SNMP-COMMUNITY-MIB
		MustOID("1.3.6.1.6.3.12.1.3"), // snmpTargetParamsTable
	}}
}

// EngineID returns the agent's authoritative engine ID.
func (a *Agent) EngineID() []byte { return append([]byte(nil), a.engineID...) }

// EngineTime returns seconds since the engine last (re)initialised.
func (a *Agent) EngineTime() int32 {
	return int32(time.Since(a.startedAt).Seconds())
}

// UpTimeTicks returns sysUpTime in hundredths of a second.
func (a *Agent) UpTimeTicks() uint32 {
	return uint32(time.Since(a.startedAt).Milliseconds() / 10)
}

func (a *Agent) registerSystemGroup(sys SystemConfig) {
	if sys.Descr == "" {
		sys.Descr = "snmp4go agent"
	}
	if sys.ObjectID == nil {
		sys.ObjectID = MustOID("1.3.6.1.4.1.0")
	}
	if sys.Services == 0 {
		sys.Services = 72 // application + end-to-end, typical host value
	}
	a.sysContact = StringScalar(OIDSysContact, ReadWrite, sys.Contact)
	a.sysName = StringScalar(OIDSysName, ReadWrite, sys.Name)
	a.sysLocation = StringScalar(OIDSysLocation, ReadWrite, sys.Location)
	a.Register(
		StringScalar(OIDSysDescr, ReadOnly, sys.Descr),
		OIDScalar(OIDSysObjectID, ReadOnly, sys.ObjectID),
		TimeTicksScalar(OIDSysUpTime, 0, WithGetter(func(context.Context) (uint32, error) {
			return a.UpTimeTicks(), nil
		})),
		a.sysContact, a.sysName, a.sysLocation,
		Int32Scalar(OIDSysServices, ReadOnly, sys.Services),
	)
}

// Register adds managed objects to the default context.
func (a *Agent) Register(objects ...ManagedObject) {
	for _, obj := range objects {
		if dt, ok := obj.(*dynTable); ok {
			dt.version = &a.stateVersion
		}
	}
	a.contexts[""].Register(objects...)
}

// RegisterContext adds managed objects to a named SNMPv3 context,
// creating the context if needed.
func (a *Agent) RegisterContext(name string, objects ...ManagedObject) {
	a.mu.Lock()
	reg, ok := a.contexts[name]
	if !ok {
		reg = &Registry{}
		a.contexts[name] = reg
	}
	a.mu.Unlock()
	reg.Register(objects...)
}

func (a *Agent) registryFor(contextName string) *Registry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.contexts[contextName]
}

func (a *Agent) logf(format string, args ...any) {
	if a.cfg.Logger != nil {
		a.cfg.Logger(format, args...)
	}
}

func (a *Agent) incStat(oid OID) uint32 {
	a.statsMu.Lock()
	defer a.statsMu.Unlock()
	a.stats[oid.String()]++
	if len(oid) > 0 && oid[len(oid)-1] == 0 {
		a.stats[oid.Parent().String()]++
	}
	return a.stats[oid.String()]
}

func (a *Agent) allowed(ctx context.Context, req RequestInfo, oid OID, write bool) bool {
	if a.cfg.AccessControl != nil {
		return a.cfg.AccessControl.Allowed(ctx, req, oid, write)
	}
	return a.vacm.allowed(req, oid, write)
}

func (a *Agent) getUser(name string) *User {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	return a.users[name]
}

func (a *Agent) usersSnapshot() map[string]*User {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	out := make(map[string]*User, len(a.users))
	for name, u := range a.users {
		out[name] = u
	}
	return out
}

// ProcessMessage handles one decoded request and returns the response
// message to send, or nil if the request must be silently dropped
// (unknown community, traps, malformed requests). Decode errors from
// DecodeMessage should be passed via ProcessDecodeError instead.
func (a *Agent) ProcessMessage(ctx context.Context, msg *Message, source net.Addr) *Message {
	if msg == nil || msg.PDU == nil {
		return nil
	}
	if msg.Version == Version3 {
		if resp := a.checkV3(ctx, msg); resp != nil {
			return resp
		}
	} else {
		a.stateMu.RLock()
		entry, ok := a.commNames[msg.Community]
		a.stateMu.RUnlock()
		if !ok {
			a.incStat(oidSnmpInCommunityNames)
			a.incStat(oidSnmpSilentDrops)
			a.logf("dropping request with unknown community from %v", source)
			return nil
		}
		a.incStat(oidSnmpInCommunityUses)
		// RFC 3584: the community maps to a securityName and context.
		msg.SecurityName = entry.securityName
		if entry.contextName != "" {
			msg.ContextName = entry.contextName
		}
	}

	req := RequestInfo{
		Version:      msg.Version,
		SecurityName: msg.SecurityName,
		Level:        msg.Level,
		ContextName:  msg.ContextName,
		Source:       source,
	}
	a.countRequest(msg.PDU)
	reg := a.registryFor(msg.ContextName)
	if reg == nil {
		if msg.Version == Version3 {
			return a.report(msg, oidSnmpUnknownContexts.Append(0))
		}
		a.incStat(oidSnmpSilentDrops)
		return nil
	}

	switch msg.PDU.Type {
	case PDUGetRequest:
		return a.respond(msg, a.handleGet(ctx, req, reg, msg.PDU))
	case PDUGetNextRequest:
		return a.respond(msg, a.handleGetNext(ctx, req, reg, msg.PDU))
	case PDUGetBulkRequest:
		if msg.Version == Version1 {
			return nil // GETBULK does not exist in SNMPv1
		}
		return a.respond(msg, a.handleGetBulk(ctx, req, reg, msg.PDU, a.responseLimit(msg)))
	case PDUSetRequest:
		return a.respond(msg, a.handleSet(ctx, req, reg, msg.PDU))
	case PDUInformRequest:
		// Acknowledge with the same varbinds (RFC 3416 section 4.2.7).
		resp := &PDU{Type: PDUResponse, RequestID: msg.PDU.RequestID, Varbinds: msg.PDU.Varbinds}
		return a.respond(msg, resp)
	default:
		return nil // traps and responses need no reply
	}
}

// ProcessDecodeError turns a DecodeMessage failure into a Report PDU
// when the failure is a USM error on a reportable message.
func (a *Agent) ProcessDecodeError(msg *Message, err error) *Message {
	var secErr *SecurityError
	if msg == nil || !errors.As(err, &secErr) || !msg.Reportable {
		return nil
	}
	return a.report(msg, secErr.Counter)
}

// checkV3 validates engine ID and timeliness, returning a Report
// message if the request must not be processed further.
func (a *Agent) checkV3(_ context.Context, msg *Message) *Message {
	if len(msg.EngineID) == 0 || !bytesEqual(msg.EngineID, a.engineID) {
		if msg.Reportable {
			return a.report(msg, OIDUsmUnknownEngineIDs)
		}
		return &Message{} // sentinel: drop
	}
	user := a.getUser(msg.UserName)
	if user == nil {
		// RFC 3414 section 3.2 step 4 applies at every level;
		// discovery (unknown/empty engine ID) is handled above.
		if msg.Reportable {
			return a.report(msg, OIDUsmUnknownUserNames)
		}
		return &Message{}
	}
	if msg.Level < user.Level() {
		// Never serve a user below its configured security level.
		if msg.Reportable {
			return a.report(msg, OIDUsmUnsupportedSecLevels)
		}
		return &Message{}
	}
	if msg.Level >= AuthNoPriv {
		now := a.EngineTime()
		if msg.EngineBoots != a.boots || abs32(msg.EngineTime-now) > 150 {
			if msg.Reportable {
				return a.report(msg, OIDUsmNotInTimeWindows)
			}
			return &Message{}
		}
	}
	return nil
}

func abs32(v int32) int32 {
	if v < 0 {
		return -v
	}
	return v
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// report builds a Report PDU carrying the given counter. Reports are
// sent at authNoPriv when the user is known and authenticated,
// otherwise noAuthNoPriv (engine discovery).
func (a *Agent) report(req *Message, counter OID) *Message {
	count := a.incStat(counter)
	var requestID int32
	if req.PDU != nil {
		requestID = req.PDU.RequestID
	}
	resp := &Message{
		Version:         Version3,
		MsgID:           req.MsgID,
		MsgMaxSize:      req.MsgMaxSize,
		SecurityModel:   SecurityModelUSM,
		EngineID:        a.engineID,
		EngineBoots:     a.boots,
		EngineTime:      a.EngineTime(),
		UserName:        req.UserName,
		ContextEngineID: a.engineID,
		ContextName:     req.ContextName,
		PDU: &PDU{
			Type:      PDUReport,
			RequestID: requestID,
			Varbinds:  []Varbind{{OID: counter, Value: Counter32Value(count)}},
		},
	}
	if user := a.getUser(req.UserName); user != nil && user.AuthProtocol != AuthNone &&
		bytesEqual(req.EngineID, a.engineID) {
		// Authenticate the report, but never encrypt it.
		reportUser := *user
		reportUser.PrivProtocol = PrivNone
		resp.User = &reportUser
	}
	return resp
}

// respond wraps a response PDU in a message mirroring the request's
// version, community / USM parameters and context.
func (a *Agent) respond(req *Message, pdu *PDU) *Message {
	resp := &Message{
		Version:   req.Version,
		Community: req.Community,
		PDU:       pdu,
	}
	if req.Version == Version3 {
		resp.MsgID = req.MsgID
		resp.MsgMaxSize = req.MsgMaxSize
		resp.SecurityModel = SecurityModelUSM
		resp.EngineID = a.engineID
		resp.EngineBoots = a.boots
		resp.EngineTime = a.EngineTime()
		resp.UserName = req.UserName
		resp.ContextEngineID = a.engineID
		resp.ContextName = req.ContextName
		if user := a.getUser(req.UserName); user != nil {
			// Reply at the level the request used.
			replyUser := *user
			if req.Level < AuthPriv {
				replyUser.PrivProtocol = PrivNone
			}
			if req.Level < AuthNoPriv {
				replyUser.AuthProtocol = AuthNone
				replyUser.PrivProtocol = PrivNone
			}
			resp.User = &replyUser
		}
	}
	return resp
}

func (a *Agent) handleGet(ctx context.Context, req RequestInfo, reg *Registry, pdu *PDU) *PDU {
	resp := &PDU{Type: PDUResponse, RequestID: pdu.RequestID}
	for i, vb := range pdu.Varbinds {
		if !a.allowed(ctx, req, vb.OID, false) {
			if req.Version == Version1 {
				return errorPDU(pdu, ErrNoSuchName, i+1)
			}
			resp.Varbinds = append(resp.Varbinds, Varbind{vb.OID, NoSuchObjectValue()})
			continue
		}
		got, err := regGet(ctx, reg, vb.OID)
		if err == nil && req.Version == Version1 && got.Value.Kind == KindCounter64 {
			// Counter64 does not exist in SNMPv1 (RFC 3584 4.2).
			return errorPDU(pdu, ErrNoSuchName, i+1)
		}
		if err != nil {
			if req.Version == Version1 {
				return errorPDU(pdu, ErrNoSuchName, i+1)
			}
			resp.Varbinds = append(resp.Varbinds, Varbind{vb.OID, exceptionValue(err)})
			continue
		}
		resp.Varbinds = append(resp.Varbinds, got)
	}
	return resp
}

func (a *Agent) handleGetNext(ctx context.Context, req RequestInfo, reg *Registry, pdu *PDU) *PDU {
	resp := &PDU{Type: PDUResponse, RequestID: pdu.RequestID}
	for i, vb := range pdu.Varbinds {
		next, err := a.nextAllowed(ctx, req, reg, vb.OID)
		if err == nil && req.Version == Version1 && next.Value.Kind == KindCounter64 {
			return errorPDU(pdu, ErrNoSuchName, i+1)
		}
		if err != nil {
			if req.Version == Version1 {
				return errorPDU(pdu, ErrNoSuchName, i+1)
			}
			resp.Varbinds = append(resp.Varbinds, Varbind{vb.OID, EndOfMibViewValue()})
			continue
		}
		resp.Varbinds = append(resp.Varbinds, next)
	}
	return resp
}

// responseLimit is the effective response size cap for a request.
func (a *Agent) responseLimit(req *Message) int {
	limit := a.cfg.MaxMessageSize
	if limit <= 0 {
		limit = 65507
	}
	if req != nil && req.MsgMaxSize > 0 && int(req.MsgMaxSize) < limit {
		limit = int(req.MsgMaxSize)
	}
	if limit < 484 {
		limit = 484 // RFC 3412 minimum msgMaxSize
	}
	return limit
}

func (a *Agent) handleGetBulk(ctx context.Context, req RequestInfo, reg *Registry, pdu *PDU, sizeLimit int) *PDU {
	resp := &PDU{Type: PDUResponse, RequestID: pdu.RequestID}
	nonRepeaters := int(pdu.NonRepeaters)
	maxReps := int(pdu.MaxRepetitions)
	if nonRepeaters < 0 {
		nonRepeaters = 0
	}
	if nonRepeaters > len(pdu.Varbinds) {
		nonRepeaters = len(pdu.Varbinds)
	}
	if maxReps < 0 {
		maxReps = 0
	}
	// Bound generation before doing any work: a hostile
	// max-repetitions must not turn into unbounded CPU/memory.
	// Budget roughly 16 bytes per varbind against the response
	// size limit, with an absolute cap; encodeResponse trims the
	// final encoding to fit exactly.
	maxVarbinds := sizeLimit / 16
	if maxVarbinds < 10 {
		maxVarbinds = 10
	}
	if maxVarbinds > 10000 {
		maxVarbinds = 10000
	}
	if repeaters := len(pdu.Varbinds) - nonRepeaters; repeaters > 0 {
		if budget := (maxVarbinds - nonRepeaters) / repeaters; maxReps > budget {
			maxReps = budget
		}
		if maxReps < 0 {
			maxReps = 0
		}
	}
	// Non-repeaters: one successor each.
	for i := 0; i < nonRepeaters; i++ {
		next, err := a.nextAllowed(ctx, req, reg, pdu.Varbinds[i].OID)
		if err != nil {
			resp.Varbinds = append(resp.Varbinds, Varbind{pdu.Varbinds[i].OID, EndOfMibViewValue()})
		} else {
			resp.Varbinds = append(resp.Varbinds, next)
		}
	}
	// Repeaters: maxReps rounds, column by column (RFC 3416 4.2.3).
	cursors := make([]OID, len(pdu.Varbinds)-nonRepeaters)
	for i := range cursors {
		cursors[i] = pdu.Varbinds[nonRepeaters+i].OID
	}
	done := make([]bool, len(cursors))
	for round := 0; round < maxReps; round++ {
		active := 0
		for i := range cursors {
			if done[i] {
				continue
			}
			active++
			next, err := a.nextAllowed(ctx, req, reg, cursors[i])
			if err != nil {
				// Emit endOfMibView once for this column, then
				// stop generating rounds for it (RFC 3416 4.2.3).
				resp.Varbinds = append(resp.Varbinds, Varbind{cursors[i], EndOfMibViewValue()})
				done[i] = true
			} else {
				resp.Varbinds = append(resp.Varbinds, next)
				cursors[i] = next.OID
			}
		}
		if active == 0 {
			break
		}
	}
	return resp
}

func (a *Agent) handleSet(ctx context.Context, req RequestInfo, reg *Registry, pdu *PDU) *PDU {
	a.setMu.Lock()
	defer a.setMu.Unlock()

	// Phase 1: prepare (validate) every varbind.
	txs := make([]SetTransaction, len(pdu.Varbinds))
	cleanup := func() {
		for _, tx := range txs {
			if tx != nil {
				tx.Cleanup(ctx)
			}
		}
	}
	for i, vb := range pdu.Varbinds {
		if !a.allowed(ctx, req, vb.OID, true) {
			cleanup()
			status := ErrAuthorizationError
			if req.Version == Version1 {
				status = mapErrorStatusV1(status)
			}
			return errorPDU(pdu, status, i+1)
		}
		obj := regFind(reg, vb.OID)
		if obj == nil {
			cleanup()
			status := ErrNoCreation
			if req.Version == Version1 {
				status = ErrNoSuchName
			}
			return errorPDU(pdu, status, i+1)
		}
		tx, err := obj.PrepareSet(ctx, vb)
		if err != nil {
			cleanup()
			return errorPDU(pdu, statusOf(err, req.Version), i+1)
		}
		txs[i] = tx
	}
	// Phase 2: commit all; undo earlier commits on failure.
	for i, tx := range txs {
		if err := tx.Commit(ctx); err != nil {
			undoFailed := false
			for j := i - 1; j >= 0; j-- {
				if uerr := txs[j].Undo(ctx); uerr != nil {
					undoFailed = true
				}
			}
			cleanup()
			status := ErrCommitFailed
			if undoFailed {
				status = ErrUndoFailed
			}
			if req.Version == Version1 {
				status = mapErrorStatusV1(status)
			}
			return errorPDU(pdu, status, i+1)
		}
	}
	cleanup()
	a.stateVersion.Add(1)
	return &PDU{Type: PDUResponse, RequestID: pdu.RequestID, Varbinds: pdu.Varbinds}
}

func errorPDU(req *PDU, status ErrorStatus, index int) *PDU {
	return &PDU{
		Type:        PDUResponse,
		RequestID:   req.RequestID,
		ErrorStatus: status,
		ErrorIndex:  int32(index),
		Varbinds:    req.Varbinds,
	}
}

func exceptionValue(err error) Value {
	switch {
	case errors.Is(err, ErrNoSuchInstance):
		return NoSuchInstanceValue()
	case errors.Is(err, ErrEndOfMibView):
		return EndOfMibViewValue()
	default:
		return NoSuchObjectValue()
	}
}

// mapErrorStatusV1 maps an SNMPv2 error status onto the SNMPv1 set
// (RFC 3584 section 4.4).
func mapErrorStatusV1(status ErrorStatus) ErrorStatus {
	switch status {
	case ErrTooBig, ErrNoSuchName, ErrBadValue, ErrReadOnly, ErrGenErr:
		return status
	case ErrWrongType, ErrWrongLength, ErrWrongEncoding, ErrWrongValue, ErrInconsistentValue:
		return ErrBadValue
	case ErrNoAccess, ErrNoCreation, ErrAuthorizationError, ErrNotWritable, ErrInconsistentName:
		return ErrNoSuchName
	default: // resourceUnavailable, commitFailed, undoFailed, unknown
		return ErrGenErr
	}
}

func statusOf(err error, version Version) ErrorStatus {
	var me *MOError
	if errors.As(err, &me) {
		if version == Version1 {
			return mapErrorStatusV1(me.Status)
		}
		if me.Status < ErrNoError || me.Status > ErrInconsistentName {
			return ErrGenErr
		}
		return me.Status
	}
	return ErrGenErr
}

func regFind(reg *Registry, oid OID) ManagedObject {
	for _, entry := range reg.snapshot() {
		if oid.HasPrefix(entry.scope) {
			return entry.obj
		}
	}
	return nil
}

func regGet(ctx context.Context, reg *Registry, oid OID) (Varbind, error) {
	var lastErr error = ErrNoSuchObject
	for _, entry := range reg.snapshot() {
		if !oid.HasPrefix(entry.scope) && !entry.scope.HasPrefix(oid) {
			continue
		}
		vb, err := entry.obj.Get(ctx, oid)
		if err == nil {
			return vb, nil
		}
		if errors.Is(err, ErrNoSuchInstance) {
			lastErr = err
		}
	}
	return Varbind{}, lastErr
}

// nextAllowed finds the next instance in the requester's view,
// skipping (never leaking) instances outside it.
func (a *Agent) nextAllowed(ctx context.Context, req RequestInfo, reg *Registry, from OID) (Varbind, error) {
	cursor := from
	for {
		var best *Varbind
		for _, entry := range reg.snapshot() {
			// Prune subtrees that lie entirely at or before the
			// cursor: their instances cannot be the next one.
			if entry.scope.Compare(cursor) < 0 && !cursor.HasPrefix(entry.scope) {
				continue
			}
			vb, err := entry.obj.Next(ctx, cursor)
			if err != nil {
				continue
			}
			if vb.OID.Compare(cursor) <= 0 {
				continue // defensive: object violated the Next contract
			}
			if best == nil || vb.OID.Compare(best.OID) < 0 {
				candidate := vb
				best = &candidate
			}
		}
		if best == nil {
			return Varbind{}, ErrEndOfMibView
		}
		if a.allowed(ctx, req, best.OID, false) {
			return *best, nil
		}
		cursor = best.OID
	}
}

// ---- Serving --------------------------------------------------------------

// ListenAndServe serves the agent on network ("udp", "udp4", "udp6",
// "tcp", "tcp4", "tcp6") at addr until ctx is cancelled.
func (a *Agent) ListenAndServe(ctx context.Context, network, addr string) error {
	switch network {
	case "udp", "udp4", "udp6":
		pc, err := net.ListenPacket(network, addr)
		if err != nil {
			return err
		}
		return a.ServePacketConn(ctx, pc)
	case "tcp", "tcp4", "tcp6":
		ln, err := net.Listen(network, addr)
		if err != nil {
			return err
		}
		return a.ServeListener(ctx, ln)
	default:
		return fmt.Errorf("snmp4go: unsupported network %q", network)
	}
}

// ServePacketConn serves SNMP over a packet connection (UDP).
// At most AgentConfig.MaxConcurrentRequests packets are processed
// concurrently; excess packets are dropped (and counted as silent
// drops) rather than spawning unbounded goroutines.
func (a *Agent) ServePacketConn(ctx context.Context, pc net.PacketConn) error {
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	maxConc := a.cfg.MaxConcurrentRequests
	if maxConc <= 0 {
		maxConc = 256
	}
	sem := make(chan struct{}, maxConc)
	buf := make([]byte, 65535)
	for {
		n, source, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			a.incStat(oidSnmpSilentDrops)
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-sem }()
			if resp := a.handlePacket(ctx, packet, source); resp != nil {
				if _, err := pc.WriteTo(resp, source); err != nil {
					a.logf("write to %v: %v", source, err)
				}
			}
		}()
	}
}

// ServeListener serves SNMP over a stream listener (TCP). Messages
// are framed by their BER length (RFC 3430). Connections are capped
// (AgentConfig.MaxConnections), idle connections time out
// (AgentConfig.ReadTimeout), and cancelling ctx closes established
// connections as well as the listener.
func (a *Agent) ServeListener(ctx context.Context, ln net.Listener) error {
	maxConns := a.cfg.MaxConnections
	if maxConns <= 0 {
		maxConns = 128
	}
	sem := make(chan struct{}, maxConns)
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	go func() {
		<-ctx.Done()
		ln.Close()
		mu.Lock()
		for conn := range conns {
			conn.Close()
		}
		mu.Unlock()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			a.incStat(oidSnmpSilentDrops)
			conn.Close()
			continue
		}
		mu.Lock()
		conns[conn] = struct{}{}
		mu.Unlock()
		go func() {
			defer func() {
				<-sem
				mu.Lock()
				delete(conns, conn)
				mu.Unlock()
			}()
			a.serveConn(ctx, conn)
		}()
	}
}

func (a *Agent) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	readTimeout := a.cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 60 * time.Second
	}
	reader := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(readTimeout))
		packet, err := readBERMessage(reader, a.maxIncomingMessage())
		if err != nil {
			return
		}
		if resp := a.handlePacket(ctx, packet, conn.RemoteAddr()); resp != nil {
			conn.SetWriteDeadline(time.Now().Add(readTimeout))
			if _, err := conn.Write(resp); err != nil {
				return
			}
		}
	}
}

// maxIncomingMessage bounds allocation for one incoming stream
// message, validated from the BER header before allocating.
func (a *Agent) maxIncomingMessage() int {
	limit := 65507
	if a.cfg.MaxMessageSize > limit {
		limit = a.cfg.MaxMessageSize
	}
	if limit > 16<<20 {
		limit = 16 << 20
	}
	return limit
}

func (a *Agent) handlePacket(ctx context.Context, packet []byte, source net.Addr) []byte {
	a.incStat(oidSnmpInPkts)
	msg, err := DecodeMessage(packet, a.usersSnapshot())
	if err != nil {
		if resp := a.ProcessDecodeError(msg, err); resp != nil {
			return a.encodeResponse(resp, msg)
		}
		a.logf("dropping undecodable packet from %v: %v", source, err)
		return nil
	}
	resp := a.ProcessMessage(ctx, msg, source)
	if resp == nil || resp.PDU == nil {
		return nil // dropped, or the checkV3 drop sentinel
	}
	return a.encodeResponse(resp, msg)
}

func (a *Agent) encodeResponse(resp, req *Message) []byte {
	limit := a.responseLimit(req)
	data, err := resp.Encode()
	if err != nil {
		a.logf("encoding response: %v", err)
		return nil
	}
	if len(data) <= limit {
		return data
	}
	// Oversized. Only a GETBULK response may be trimmed varbind by
	// varbind (RFC 3416 section 4.2.3); every other confirmed
	// operation gets an alternate Response with error-status tooBig,
	// error-index 0 and an empty varbind list (sections 4.2.1,
	// 4.2.2, 4.2.5, 4.2.7). A Report is never stamped tooBig: if it
	// does not fit, it is discarded.
	if resp.PDU.Type == PDUReport {
		a.incStat(oidSnmpSilentDrops)
		return nil
	}
	if req != nil && req.PDU != nil && req.PDU.Type == PDUGetBulkRequest &&
		resp.PDU.Type == PDUResponse {
		for len(resp.PDU.Varbinds) > 0 && len(data) > limit {
			resp.PDU.Varbinds = resp.PDU.Varbinds[:len(resp.PDU.Varbinds)-1]
			data, err = resp.Encode()
			if err != nil {
				return nil
			}
		}
		if len(data) <= limit {
			return data
		}
	}
	resp.PDU.Type = PDUResponse
	resp.PDU.ErrorStatus = ErrTooBig
	resp.PDU.ErrorIndex = 0
	resp.PDU.Varbinds = nil
	data, err = resp.Encode()
	if err != nil {
		return nil
	}
	if len(data) > limit {
		a.incStat(oidSnmpSilentDrops)
		return nil
	}
	a.incStat(oidSnmpOutTooBigs)
	return data
}

// readBERMessage reads one BER-encoded message from a stream,
// rejecting anything over maxLen before allocating the body.
func readBERMessage(r *bufio.Reader, maxLen int) ([]byte, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if tag != tagSequence {
		return nil, fmt.Errorf("snmp4go: message tag 0x%02x, want SEQUENCE", tag)
	}
	lenByte, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	header := []byte{tag, lenByte}
	var length int
	if lenByte < 0x80 {
		length = int(lenByte)
	} else {
		n := int(lenByte & 0x7f)
		if n == 0 || n > 4 {
			return nil, fmt.Errorf("snmp4go: invalid BER length-of-length %d", n)
		}
		for i := 0; i < n; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			header = append(header, b)
			length = length<<8 | int(b)
		}
	}
	if length < 0 || length > maxLen {
		return nil, fmt.Errorf("snmp4go: message too large: %d bytes (limit %d)", length, maxLen)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}
