package snmp4go

// Standard framework MIBs: SNMPv2-MIB (RFC 3418), SNMP-FRAMEWORK-MIB
// (RFC 3411), SNMP-MPD-MIB (RFC 3412) and SNMP-USER-BASED-SM-MIB
// (RFC 3414). VACM, TARGET, NOTIFICATION and COMMUNITY MIBs live in
// vacm.go and target.go.

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// StorageType values (RFC 2579 section 7.1.7).
const (
	StorageOther       = 1
	StorageVolatile    = 2
	StorageNonVolatile = 3
	StoragePermanent   = 4
	StorageReadOnly    = 5
)

// ---- dynamic table helper -------------------------------------------------
//
// dynTable is a ManagedObject backed by a row-generating function.
// The framework MIB tables reflect live agent state (users, views,
// targets), so rows are materialised on each access rather than
// stored in a Table.

type dynColumn struct {
	id     uint32
	access Access
}

type dynRow struct {
	index  OID
	values map[uint32]Value
}

type dynTable struct {
	base    OID // table OID
	entry   OID // entry OID (base.1 unless overridden)
	columns []dynColumn
	rows    func() []dynRow
	prepare func(ctx context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error)

	// Instance cache: materialising rows on every GETNEXT made
	// walks quadratic. The cache is valid while the agent state
	// version is unchanged and for at most dynCacheTTL (values
	// such as uptimes stay fresh enough, and a walk sees a
	// consistent snapshot).
	version     *atomic.Uint64
	cacheMu     sync.Mutex
	cached      []Varbind
	cachedVer   uint64
	cachedUntil time.Time
}

const dynCacheTTL = 10 * time.Millisecond

func (t *dynTable) Scope() OID { return t.base.Clone() }

func (t *dynTable) instances() []Varbind {
	var ver uint64
	if t.version != nil {
		ver = t.version.Load()
	}
	t.cacheMu.Lock()
	if t.cached != nil && t.cachedVer == ver && time.Now().Before(t.cachedUntil) {
		out := t.cached
		t.cacheMu.Unlock()
		return out
	}
	t.cacheMu.Unlock()

	var out []Varbind
	rows := t.rows()
	for _, col := range t.columns {
		if !col.access.CanRead() {
			continue
		}
		for _, row := range rows {
			v, ok := row.values[col.id]
			if !ok {
				continue
			}
			oid := t.entry.Append(append([]uint32{col.id}, row.index...)...)
			out = append(out, Varbind{OID: oid, Value: v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OID.Compare(out[j].OID) < 0 })
	t.cacheMu.Lock()
	t.cached, t.cachedVer = out, ver
	t.cachedUntil = time.Now().Add(dynCacheTTL)
	t.cacheMu.Unlock()
	return out
}

func (t *dynTable) Get(_ context.Context, oid OID) (Varbind, error) {
	instances := t.instances()
	i := sort.Search(len(instances), func(i int) bool {
		return instances[i].OID.Compare(oid) >= 0
	})
	if i < len(instances) && instances[i].OID.Equal(oid) {
		return instances[i], nil
	}
	if oid.HasPrefix(t.base) {
		return Varbind{}, ErrNoSuchInstance
	}
	return Varbind{}, ErrNoSuchObject
}

func (t *dynTable) Next(_ context.Context, oid OID) (Varbind, error) {
	instances := t.instances()
	i := sort.Search(len(instances), func(i int) bool {
		return instances[i].OID.Compare(oid) > 0
	})
	if i < len(instances) {
		return instances[i], nil
	}
	return Varbind{}, ErrEndOfMibView
}

func (t *dynTable) PrepareSet(ctx context.Context, vb Varbind) (SetTransaction, error) {
	if !vb.OID.HasPrefix(t.entry) || len(vb.OID) <= len(t.entry)+1 {
		return nil, moErr(ErrNoCreation, "%s is not a table instance", vb.OID)
	}
	colID := vb.OID[len(t.entry)]
	index := vb.OID[len(t.entry)+1:].Clone()
	for _, col := range t.columns {
		if col.id == colID {
			if !col.access.CanWrite() {
				return nil, moErr(ErrNotWritable, "column %d is %s", colID, col.access)
			}
			if t.prepare == nil {
				return nil, moErr(ErrNotWritable, "table is read-only")
			}
			return t.prepare(ctx, vb, colID, index)
		}
	}
	return nil, moErr(ErrNoCreation, "unknown column %d", colID)
}

// funcTx adapts closures to SetTransaction.
type funcTx struct {
	commit  func() error
	undo    func() error
	cleanup func()
	done    bool
}

func (tx *funcTx) Commit(context.Context) error {
	if tx.commit != nil {
		if err := tx.commit(); err != nil {
			return err
		}
	}
	tx.done = true
	return nil
}
func (tx *funcTx) Undo(context.Context) error {
	if tx.done && tx.undo != nil {
		if err := tx.undo(); err != nil {
			return err
		}
	}
	tx.done = false
	return nil
}
func (tx *funcTx) Cleanup(context.Context) {
	if tx.cleanup != nil {
		tx.cleanup()
	}
}

// Index encoding helpers. String indexes in the framework MIBs are
// length-prefixed (SnmpAdminString is not IMPLIED).
func indexString(s string) OID {
	oid := OID{uint32(len(s))}
	for i := 0; i < len(s); i++ {
		oid = append(oid, uint32(s[i]))
	}
	return oid
}

func indexBytes(b []byte) OID {
	oid := OID{uint32(len(b))}
	for _, c := range b {
		oid = append(oid, uint32(c))
	}
	return oid
}

// parseIndexString reads a length-prefixed string at pos, returning
// the string and the position after it.
func parseIndexString(oid OID, pos int) (string, int, error) {
	if pos >= len(oid) {
		return "", pos, fmt.Errorf("index truncated")
	}
	n := int(oid[pos])
	pos++
	if pos+n > len(oid) {
		return "", pos, fmt.Errorf("index string overruns OID")
	}
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		if oid[pos+i] > 255 {
			return "", pos, fmt.Errorf("index arc %d not an octet", oid[pos+i])
		}
		b[i] = byte(oid[pos+i])
	}
	return string(b), pos + n, nil
}

func parseIndexBytes(oid OID, pos int) ([]byte, int, error) {
	s, next, err := parseIndexString(oid, pos)
	return []byte(s), next, err
}

// ---- TestAndIncr spin lock ------------------------------------------------

// spinLock implements the TestAndIncr textual convention
// (RFC 2579 section 7.1.6): a SET must carry the current value, and
// a successful SET increments it.
type spinLock struct {
	oid OID
	mu  sync.Mutex
	val int32
}

func (s *spinLock) Scope() OID { return s.oid.Clone() }
func (s *spinLock) Get(_ context.Context, oid OID) (Varbind, error) {
	if !oid.Equal(s.oid.Append(0)) {
		return Varbind{}, ErrNoSuchInstance
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return Varbind{OID: oid, Value: Integer32Value(s.val)}, nil
}
func (s *spinLock) Next(ctx context.Context, oid OID) (Varbind, error) {
	if oid.Compare(s.oid.Append(0)) >= 0 {
		return Varbind{}, ErrEndOfMibView
	}
	return s.Get(ctx, s.oid.Append(0))
}
func (s *spinLock) PrepareSet(_ context.Context, vb Varbind) (SetTransaction, error) {
	if vb.Value.Kind != KindInteger32 {
		return nil, moErr(ErrWrongType, "spin lock wants Integer32")
	}
	s.mu.Lock()
	current := s.val
	s.mu.Unlock()
	if vb.Value.Int != current {
		return nil, moErr(ErrInconsistentValue,
			"TestAndIncr: SET value %d != current %d", vb.Value.Int, current)
	}
	return &funcTx{commit: func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.val != current {
			return moErr(ErrCommitFailed, "spin lock changed during SET")
		}
		s.val++
		if s.val < 0 {
			s.val = 0
		}
		return nil
	}}, nil
}

// ---- counters -------------------------------------------------------------

func (a *Agent) counterValue(oid OID) uint32 {
	a.statsMu.Lock()
	defer a.statsMu.Unlock()
	return a.stats[oid.String()]
}

func (a *Agent) counterScalar(oid OID) *Scalar[uint32] {
	return Counter32Scalar(oid, 0, WithGetter(func(context.Context) (uint32, error) {
		return a.counterValue(oid), nil
	}))
}

// SNMPv2-MIB snmp group OIDs (1.3.6.1.2.1.11.*).
func snmpGroupOID(n uint32) OID { return OID{1, 3, 6, 1, 2, 1, 11, n} }

var (
	oidSnmpInPkts            = snmpGroupOID(1)
	oidSnmpInBadVersions     = snmpGroupOID(3)
	oidSnmpInCommunityNames  = snmpGroupOID(4)
	oidSnmpInCommunityUses   = snmpGroupOID(5)
	oidSnmpInASNParseErrs    = snmpGroupOID(6)
	oidSnmpInTooBigs         = snmpGroupOID(7)
	oidSnmpInNoSuchNames     = snmpGroupOID(8)
	oidSnmpInBadValues       = snmpGroupOID(9)
	oidSnmpInReadOnlys       = snmpGroupOID(10)
	oidSnmpInGenErrs         = snmpGroupOID(11)
	oidSnmpInTotalReqVars    = snmpGroupOID(12)
	oidSnmpInTotalSetVars    = snmpGroupOID(13)
	oidSnmpInGetRequests     = snmpGroupOID(14)
	oidSnmpInGetNexts        = snmpGroupOID(15)
	oidSnmpInSetRequests     = snmpGroupOID(16)
	oidSnmpInGetResponses    = snmpGroupOID(17)
	oidSnmpInTraps           = snmpGroupOID(18)
	oidSnmpOutTooBigs        = snmpGroupOID(19)
	oidSnmpOutNoSuchNames    = snmpGroupOID(20)
	oidSnmpOutBadValues      = snmpGroupOID(21)
	oidSnmpOutGenErrs        = snmpGroupOID(22)
	oidSnmpOutGetRequests    = snmpGroupOID(23)
	oidSnmpOutGetNexts       = snmpGroupOID(24)
	oidSnmpOutSetRequests    = snmpGroupOID(25)
	oidSnmpOutGetResponses   = snmpGroupOID(26)
	oidSnmpOutTraps          = snmpGroupOID(27)
	oidSnmpEnableAuthenTraps = snmpGroupOID(28)
	oidSnmpSilentDrops       = snmpGroupOID(29)
	oidSnmpProxyDrops        = snmpGroupOID(30)

	oidMPDUnknownSecurityModels = MustOID("1.3.6.1.6.3.11.2.1.1")
	oidMPDInvalidMsgs           = MustOID("1.3.6.1.6.3.11.2.1.2")
	oidMPDUnknownPDUHandlers    = MustOID("1.3.6.1.6.3.11.2.1.3")
	oidSnmpUnknownContexts      = MustOID("1.3.6.1.6.3.12.1.5")
	oidSnmpUnavailableContexts  = MustOID("1.3.6.1.6.3.12.1.4")
)

// capability is one sysORTable row.
type capability struct {
	oid    OID
	descr  string
	upTime uint32
}

// RegisterCapability adds a sysORTable row advertising a MIB module
// this agent implements.
func (a *Agent) RegisterCapability(oid OID, descr string) {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	a.capabilities = append(a.capabilities, capability{oid, descr, a.UpTimeTicks()})
	a.sysORLastChange = a.UpTimeTicks()
	a.stateVersion.Add(1)
}

// registerFrameworkMIBs registers the standard MIB objects. Called
// from NewAgent unless DisableFrameworkMIBs is set.
func (a *Agent) registerFrameworkMIBs() {
	// SNMP-FRAMEWORK-MIB snmpEngine group.
	engine := MustOID("1.3.6.1.6.3.10.2.1")
	maxSize := a.cfg.MaxMessageSize
	if maxSize <= 0 {
		maxSize = 65507
	}
	a.Register(
		OctetStringScalar(engine.Append(1), ReadOnly, a.engineID,
			WithGetter(func(context.Context) ([]byte, error) { return a.EngineID(), nil })),
		Int32Scalar(engine.Append(2), ReadOnly, a.boots),
		Int32Scalar(engine.Append(3), ReadOnly, 0,
			WithGetter(func(context.Context) (int32, error) { return a.EngineTime(), nil })),
		Int32Scalar(engine.Append(4), ReadOnly, int32(maxSize)),
	)

	// SNMP-MPD-MIB statistics.
	a.Register(
		a.counterScalar(oidMPDUnknownSecurityModels),
		a.counterScalar(oidMPDInvalidMsgs),
		a.counterScalar(oidMPDUnknownPDUHandlers),
		// SNMP-TARGET-MIB context counters.
		a.counterScalar(oidSnmpUnavailableContexts),
		a.counterScalar(oidSnmpUnknownContexts),
	)

	// SNMPv2-MIB snmp group.
	for _, oid := range []OID{
		oidSnmpInPkts, oidSnmpInBadVersions, oidSnmpInCommunityNames,
		oidSnmpInCommunityUses, oidSnmpInASNParseErrs, oidSnmpInTooBigs,
		oidSnmpInNoSuchNames, oidSnmpInBadValues, oidSnmpInReadOnlys,
		oidSnmpInGenErrs, oidSnmpInTotalReqVars, oidSnmpInTotalSetVars,
		oidSnmpInGetRequests, oidSnmpInGetNexts, oidSnmpInSetRequests,
		oidSnmpInGetResponses, oidSnmpInTraps, oidSnmpOutTooBigs,
		oidSnmpOutNoSuchNames, oidSnmpOutBadValues, oidSnmpOutGenErrs,
		oidSnmpOutGetRequests, oidSnmpOutGetNexts, oidSnmpOutSetRequests,
		oidSnmpOutGetResponses, oidSnmpOutTraps, oidSnmpSilentDrops,
		oidSnmpProxyDrops,
	} {
		a.Register(a.counterScalar(oid))
	}
	a.Register(Int32Scalar(oidSnmpEnableAuthenTraps, ReadWrite, 2,
		WithGetter(func(context.Context) (int32, error) {
			a.stateMu.RLock()
			defer a.stateMu.RUnlock()
			return a.enableAuthenTraps, nil
		}),
		WithSetter(func(_ context.Context, v int32) error {
			if v != 1 && v != 2 {
				return fmt.Errorf("snmpEnableAuthenTraps must be 1 or 2")
			}
			a.stateMu.Lock()
			defer a.stateMu.Unlock()
			a.enableAuthenTraps = v
			return nil
		}),
	))

	// sysORLastChange + sysORTable.
	a.Register(TimeTicksScalar(MustOID("1.3.6.1.2.1.1.8"), 0,
		WithGetter(func(context.Context) (uint32, error) {
			a.stateMu.RLock()
			defer a.stateMu.RUnlock()
			return a.sysORLastChange, nil
		})))
	a.Register(&dynTable{
		base:  MustOID("1.3.6.1.2.1.1.9"),
		entry: MustOID("1.3.6.1.2.1.1.9.1"),
		columns: []dynColumn{
			{2, ReadOnly}, {3, ReadOnly}, {4, ReadOnly},
		},
		rows: func() []dynRow {
			a.stateMu.RLock()
			defer a.stateMu.RUnlock()
			rows := make([]dynRow, len(a.capabilities))
			for i, c := range a.capabilities {
				rows[i] = dynRow{
					index: OID{uint32(i + 1)},
					values: map[uint32]Value{
						2: OIDValue(c.oid),
						3: StringValue(c.descr),
						4: TimeTicksValue(c.upTime),
					},
				}
			}
			return rows
		},
	})

	a.registerUSMMIB()
	a.registerVacmMIB()
	a.registerTargetMIBs()
	a.registerCommunityMIB()

	for _, c := range []capability{
		{MustOID("1.3.6.1.6.3.1"), "SNMPv2-MIB", 0},
		{MustOID("1.3.6.1.6.3.10"), "SNMP-FRAMEWORK-MIB", 0},
		{MustOID("1.3.6.1.6.3.11"), "SNMP-MPD-MIB", 0},
		{MustOID("1.3.6.1.6.3.12"), "SNMP-TARGET-MIB", 0},
		{MustOID("1.3.6.1.6.3.13"), "SNMP-NOTIFICATION-MIB", 0},
		{MustOID("1.3.6.1.6.3.15"), "SNMP-USER-BASED-SM-MIB", 0},
		{MustOID("1.3.6.1.6.3.16"), "SNMP-VIEW-BASED-ACM-MIB", 0},
		{MustOID("1.3.6.1.6.3.18"), "SNMP-COMMUNITY-MIB", 0},
	} {
		a.RegisterCapability(c.oid, c.descr)
	}
}

// countRequest bumps SNMPv2-MIB snmp group counters for one PDU.
func (a *Agent) countRequest(pdu *PDU) {
	switch pdu.Type {
	case PDUGetRequest:
		a.incStat(oidSnmpInGetRequests)
		a.addStat(oidSnmpInTotalReqVars, uint32(len(pdu.Varbinds)))
	case PDUGetNextRequest, PDUGetBulkRequest:
		a.incStat(oidSnmpInGetNexts)
		a.addStat(oidSnmpInTotalReqVars, uint32(len(pdu.Varbinds)))
	case PDUSetRequest:
		a.incStat(oidSnmpInSetRequests)
		a.addStat(oidSnmpInTotalSetVars, uint32(len(pdu.Varbinds)))
	case PDUResponse:
		a.incStat(oidSnmpInGetResponses)
	case PDUTrapV1, PDUTrapV2:
		a.incStat(oidSnmpInTraps)
	}
}

func (a *Agent) addStat(oid OID, n uint32) {
	a.statsMu.Lock()
	defer a.statsMu.Unlock()
	a.stats[oid.String()] += n
}
