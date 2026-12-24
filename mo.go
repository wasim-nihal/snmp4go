package snmp4go

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// Access is the MAX-ACCESS of a managed object (RFC 2578 section 7.3).
type Access uint8

const (
	NotAccessible Access = iota
	AccessibleForNotify
	ReadOnly
	ReadWrite
	ReadCreate
)

func (a Access) CanRead() bool  { return a >= ReadOnly }
func (a Access) CanWrite() bool { return a >= ReadWrite }
func (a Access) String() string {
	switch a {
	case NotAccessible:
		return "not-accessible"
	case AccessibleForNotify:
		return "accessible-for-notify"
	case ReadOnly:
		return "read-only"
	case ReadWrite:
		return "read-write"
	case ReadCreate:
		return "read-create"
	default:
		return fmt.Sprintf("Access(%d)", uint8(a))
	}
}

// Errors a ManagedObject returns to signal SNMP exception values.
var (
	ErrNoSuchObject   = errors.New("snmp4go: noSuchObject")
	ErrNoSuchInstance = errors.New("snmp4go: noSuchInstance")
	ErrEndOfMibView   = errors.New("snmp4go: endOfMibView")
)

// MOError carries an SNMP error-status from a managed object, for
// example wrongValue from a validation hook during SET preparation.
type MOError struct {
	Status ErrorStatus
	Msg    string
}

func (e *MOError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("snmp4go: %s: %s", e.Status, e.Msg)
	}
	return "snmp4go: " + e.Status.String()
}

func moErr(status ErrorStatus, format string, args ...any) error {
	return &MOError{Status: status, Msg: fmt.Sprintf(format, args...)}
}

// SetTransaction is one prepared varbind of an atomic SET. The agent
// prepares every varbind first; only if all preparations succeed does
// it commit them, undoing earlier commits if a later one fails. This
// two-phase commit (prepare/commit/undo/cleanup).
type SetTransaction interface {
	Commit(ctx context.Context) error
	Undo(ctx context.Context) error
	Cleanup(ctx context.Context)
}

// ManagedObject is the interface a MIB object implements to be served
// by an Agent. Scalar and Table implement it for the common cases;
// users with virtual or very large data implement it directly (or use
// VirtualObject). It is also the seam a future AgentX subagent or
// proxy forwarder will plug into: anything that can answer Get, Next
// and PrepareSet for a subtree can be registered.
type ManagedObject interface {
	// Scope returns the base OID of the subtree this object serves.
	Scope() OID
	// Get returns the varbind for an exact instance OID, or
	// ErrNoSuchObject / ErrNoSuchInstance.
	Get(ctx context.Context, oid OID) (Varbind, error)
	// Next returns the lexicographically next accessible instance
	// strictly greater than oid, or ErrEndOfMibView.
	Next(ctx context.Context, oid OID) (Varbind, error)
	// PrepareSet validates a SET varbind and returns its transaction.
	PrepareSet(ctx context.Context, vb Varbind) (SetTransaction, error)
}

// VirtualObject adapts plain functions to ManagedObject, for virtual
// tables and custom subtrees whose instances are computed on demand
// rather than stored.
type VirtualObject struct {
	Base        OID
	GetFunc     func(ctx context.Context, oid OID) (Varbind, error)
	NextFunc    func(ctx context.Context, oid OID) (Varbind, error)
	PrepareFunc func(ctx context.Context, vb Varbind) (SetTransaction, error)
}

func (v *VirtualObject) Scope() OID { return v.Base.Clone() }
func (v *VirtualObject) Get(ctx context.Context, oid OID) (Varbind, error) {
	if v.GetFunc == nil {
		return Varbind{}, ErrNoSuchObject
	}
	return v.GetFunc(ctx, oid)
}
func (v *VirtualObject) Next(ctx context.Context, oid OID) (Varbind, error) {
	if v.NextFunc == nil {
		return Varbind{}, ErrEndOfMibView
	}
	return v.NextFunc(ctx, oid)
}
func (v *VirtualObject) PrepareSet(ctx context.Context, vb Varbind) (SetTransaction, error) {
	if v.PrepareFunc == nil {
		return nil, moErr(ErrNotWritable, "%s is not writable", vb.OID)
	}
	return v.PrepareFunc(ctx, vb)
}

// ---- Scalar ---------------------------------------------------------------

// Scalar is a single-instance managed object. The instance OID is the
// object OID with a trailing .0, as SMI requires. T is the Go type the
// application works with; Encode/Decode convert to and from the wire
// Value. Use the typed constructors (Int32Scalar, StringScalar, ...)
// for the common syntaxes.
type Scalar[T any] struct {
	oid      OID
	access   Access
	encode   func(T) Value
	decode   func(Value) (T, error)
	validate func(T) error
	getter   func(ctx context.Context) (T, error)
	setter   func(ctx context.Context, v T) error

	mu    sync.RWMutex
	value T
}

// ScalarOption customises a Scalar.
type ScalarOption[T any] func(*Scalar[T])

// WithValidation rejects SET values for which fn returns an error;
// the agent reports wrongValue (or the status of an *MOError).
func WithValidation[T any](fn func(T) error) ScalarOption[T] {
	return func(s *Scalar[T]) { s.validate = fn }
}

// WithGetter makes the scalar dynamic: the value is produced on each
// read instead of stored (for example sysUpTime or a live counter).
func WithGetter[T any](fn func(ctx context.Context) (T, error)) ScalarOption[T] {
	return func(s *Scalar[T]) { s.getter = fn }
}

// WithSetter routes committed SETs to application code instead of
// storing the value. Undo calls it again with the previous value,
// obtained via the getter or the stored value.
func WithSetter[T any](fn func(ctx context.Context, v T) error) ScalarOption[T] {
	return func(s *Scalar[T]) { s.setter = fn }
}

func NewScalar[T any](oid OID, access Access, initial T,
	encode func(T) Value, decode func(Value) (T, error),
	opts ...ScalarOption[T]) *Scalar[T] {
	s := &Scalar[T]{oid: oid.Clone(), access: access, value: initial, encode: encode, decode: decode}
	for _, o := range opts {
		o(s)
	}
	return s
}

func Int32Scalar(oid OID, access Access, initial int32, opts ...ScalarOption[int32]) *Scalar[int32] {
	return NewScalar(oid, access, initial, Integer32Value, func(v Value) (int32, error) {
		if v.Kind != KindInteger32 {
			return 0, moErr(ErrWrongType, "want Integer32, got %s", v.Kind)
		}
		return v.Int, nil
	}, opts...)
}

func StringScalar(oid OID, access Access, initial string, opts ...ScalarOption[string]) *Scalar[string] {
	return NewScalar(oid, access, initial, StringValue, func(v Value) (string, error) {
		if v.Kind != KindOctetString {
			return "", moErr(ErrWrongType, "want OctetString, got %s", v.Kind)
		}
		return string(v.Bytes), nil
	}, opts...)
}

func OctetStringScalar(oid OID, access Access, initial []byte, opts ...ScalarOption[[]byte]) *Scalar[[]byte] {
	return NewScalar(oid, access, initial, OctetStringValue, func(v Value) ([]byte, error) {
		if v.Kind != KindOctetString {
			return nil, moErr(ErrWrongType, "want OctetString, got %s", v.Kind)
		}
		return append([]byte(nil), v.Bytes...), nil
	}, opts...)
}

func Counter32Scalar(oid OID, initial uint32, opts ...ScalarOption[uint32]) *Scalar[uint32] {
	return NewScalar(oid, ReadOnly, initial, Counter32Value, func(v Value) (uint32, error) {
		return 0, moErr(ErrNotWritable, "Counter32 is read-only")
	}, opts...)
}

func Counter64Scalar(oid OID, initial uint64, opts ...ScalarOption[uint64]) *Scalar[uint64] {
	return NewScalar(oid, ReadOnly, initial, Counter64Value, func(v Value) (uint64, error) {
		return 0, moErr(ErrNotWritable, "Counter64 is read-only")
	}, opts...)
}

func Gauge32Scalar(oid OID, access Access, initial uint32, opts ...ScalarOption[uint32]) *Scalar[uint32] {
	return NewScalar(oid, access, initial, Gauge32Value, func(v Value) (uint32, error) {
		if v.Kind != KindGauge32 {
			return 0, moErr(ErrWrongType, "want Gauge32, got %s", v.Kind)
		}
		return uint32(v.Uint), nil
	}, opts...)
}

func TimeTicksScalar(oid OID, initial uint32, opts ...ScalarOption[uint32]) *Scalar[uint32] {
	return NewScalar(oid, ReadOnly, initial, TimeTicksValue, func(v Value) (uint32, error) {
		return 0, moErr(ErrNotWritable, "TimeTicks is read-only")
	}, opts...)
}

func OIDScalar(oid OID, access Access, initial OID, opts ...ScalarOption[OID]) *Scalar[OID] {
	return NewScalar(oid, access, initial, OIDValue, func(v Value) (OID, error) {
		if v.Kind != KindOID {
			return nil, moErr(ErrWrongType, "want ObjectIdentifier, got %s", v.Kind)
		}
		return v.OID, nil
	}, opts...)
}

// OID returns the object OID (without the .0 instance suffix).
func (s *Scalar[T]) OID() OID { return s.oid.Clone() }

// InstanceOID returns the OID of the single instance, object OID + .0.
func (s *Scalar[T]) InstanceOID() OID { return s.oid.Append(0) }

func (s *Scalar[T]) Scope() OID { return s.oid.Clone() }

// Value returns the stored value (ignoring any dynamic getter).
func (s *Scalar[T]) Value() T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.value
}

// SetValue updates the stored value from application code.
func (s *Scalar[T]) SetValue(v T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = v
}

func (s *Scalar[T]) current(ctx context.Context) (T, error) {
	if s.getter != nil {
		return s.getter(ctx)
	}
	return s.Value(), nil
}

func (s *Scalar[T]) Get(ctx context.Context, oid OID) (Varbind, error) {
	if !oid.HasPrefix(s.oid) {
		return Varbind{}, ErrNoSuchObject
	}
	if !oid.Equal(s.InstanceOID()) || !s.access.CanRead() {
		return Varbind{}, ErrNoSuchInstance
	}
	v, err := s.current(ctx)
	if err != nil {
		return Varbind{}, err
	}
	return Varbind{OID: oid.Clone(), Value: s.encode(v)}, nil
}

func (s *Scalar[T]) Next(ctx context.Context, oid OID) (Varbind, error) {
	inst := s.InstanceOID()
	if !s.access.CanRead() || oid.Compare(inst) >= 0 {
		return Varbind{}, ErrEndOfMibView
	}
	v, err := s.current(ctx)
	if err != nil {
		return Varbind{}, err
	}
	return Varbind{OID: inst, Value: s.encode(v)}, nil
}

func (s *Scalar[T]) PrepareSet(ctx context.Context, vb Varbind) (SetTransaction, error) {
	if !vb.OID.Equal(s.InstanceOID()) {
		return nil, moErr(ErrNoCreation, "%s is not an instance of %s", vb.OID, s.oid)
	}
	if !s.access.CanWrite() {
		return nil, moErr(ErrNotWritable, "%s is %s", s.oid, s.access)
	}
	newVal, err := s.decode(vb.Value)
	if err != nil {
		return nil, err
	}
	if s.validate != nil {
		if err := s.validate(newVal); err != nil {
			var me *MOError
			if errors.As(err, &me) {
				return nil, me
			}
			return nil, moErr(ErrWrongValue, "%v", err)
		}
	}
	oldVal, err := s.current(ctx)
	if err != nil {
		return nil, err
	}
	return &scalarTx[T]{s: s, old: oldVal, new: newVal}, nil
}

type scalarTx[T any] struct {
	s         *Scalar[T]
	old, new  T
	committed bool
}

func (tx *scalarTx[T]) Commit(ctx context.Context) error {
	if tx.s.setter != nil {
		if err := tx.s.setter(ctx, tx.new); err != nil {
			return moErr(ErrCommitFailed, "%v", err)
		}
	} else {
		tx.s.SetValue(tx.new)
	}
	tx.committed = true
	return nil
}

func (tx *scalarTx[T]) Undo(ctx context.Context) error {
	if !tx.committed {
		return nil
	}
	if tx.s.setter != nil {
		if err := tx.s.setter(ctx, tx.old); err != nil {
			return moErr(ErrUndoFailed, "%v", err)
		}
	} else {
		tx.s.SetValue(tx.old)
	}
	tx.committed = false
	return nil
}

func (tx *scalarTx[T]) Cleanup(context.Context) {}

// ---- Table ----------------------------------------------------------------

// RowStatus values (RFC 2579 section 7.1.8).
const (
	RowStatusActive        = 1
	RowStatusNotInService  = 2
	RowStatusNotReady      = 3
	RowStatusCreateAndGo   = 4
	RowStatusCreateAndWait = 5
	RowStatusDestroy       = 6
)

// Column defines one columnar object of a Table.
type Column struct {
	ID          uint32 // column number within the entry
	Access      Access
	Kind        Kind
	IsRowStatus bool
	Validate    func(Value) error
}

type tableRow struct {
	index     OID // index suffix arcs
	values    map[uint32]Value
	tentative bool // created during PrepareSet, not yet committed
}

// Table is an in-memory conceptual table. Instances are addressed as
// entryOID.columnID.index, where the entry OID defaults to tableOID.1.
// For very large or externally-backed tables, implement ManagedObject
// directly or use VirtualObject instead of materialising rows here.
type Table struct {
	oid     OID
	entry   OID
	columns map[uint32]Column
	colIDs  []uint32

	mu     sync.RWMutex
	rows   map[string]*tableRow
	cached []tableInstance // sorted instance list, rebuilt when dirty
	dirty  bool
}

func NewTable(oid OID, columns []Column) *Table {
	t := &Table{
		oid:     oid.Clone(),
		entry:   oid.Append(1),
		columns: make(map[uint32]Column, len(columns)),
		rows:    make(map[string]*tableRow),
	}
	for _, c := range columns {
		t.columns[c.ID] = c
		t.colIDs = append(t.colIDs, c.ID)
	}
	sort.Slice(t.colIDs, func(i, j int) bool { return t.colIDs[i] < t.colIDs[j] })
	return t
}

func (t *Table) Scope() OID { return t.oid.Clone() }

// EntryOID returns the row entry OID (table OID + .1 by default).
func (t *Table) EntryOID() OID { return t.entry.Clone() }

// ColumnOID returns the object OID of a column.
func (t *Table) ColumnOID(id uint32) OID { return t.entry.Append(id) }

func zeroValue(k Kind) Value {
	switch k {
	case KindInteger32:
		return Integer32Value(0)
	case KindOctetString:
		return OctetStringValue(nil)
	case KindOID:
		return OIDValue(MustOID("0.0"))
	case KindCounter32:
		return Counter32Value(0)
	case KindGauge32:
		return Gauge32Value(0)
	case KindTimeTicks:
		return TimeTicksValue(0)
	case KindCounter64:
		return Counter64Value(0)
	case KindOpaque:
		return OpaqueValue(nil)
	default:
		return NullValue()
	}
}

// AddRow inserts or replaces a row. index is the index suffix (for a
// single integer index, OID{n}); values are keyed by column ID and
// missing columns take zero values.
func (t *Table) AddRow(index OID, values map[uint32]Value) {
	t.mu.Lock()
	defer t.mu.Unlock()
	row := &tableRow{index: index.Clone(), values: make(map[uint32]Value)}
	for id, col := range t.columns {
		if v, ok := values[id]; ok {
			row.values[id] = v
		} else {
			row.values[id] = zeroValue(col.Kind)
		}
	}
	t.rows[index.String()] = row
	t.dirty = true
}

// DeleteRow removes a row by index suffix.
func (t *Table) DeleteRow(index OID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.rows, index.String())
	t.dirty = true
}

// RowCount returns the number of rows.
func (t *Table) RowCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.rows)
}

type tableInstance struct {
	oid   OID
	colID uint32
	index OID
	value Value
}

// instances returns all readable instances in lexicographic order.
// Column-major ordering falls out of OID ordering, as SNMP requires.
func (t *Table) instances() []tableInstance {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cached != nil && !t.dirty {
		return t.cached
	}
	var out []tableInstance
	for _, colID := range t.colIDs {
		col := t.columns[colID]
		if !col.Access.CanRead() {
			continue
		}
		for _, row := range t.rows {
			out = append(out, tableInstance{
				oid:   t.entry.Append(append([]uint32{colID}, row.index...)...),
				colID: colID,
				index: row.index,
				value: row.values[colID],
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].oid.Compare(out[j].oid) < 0 })
	t.cached = out
	t.dirty = false
	return out
}

func (t *Table) parseInstance(oid OID) (colID uint32, index OID, ok bool) {
	if !oid.HasPrefix(t.entry) || len(oid) <= len(t.entry)+1 {
		return 0, nil, false
	}
	colID = oid[len(t.entry)]
	if _, exists := t.columns[colID]; !exists {
		return 0, nil, false
	}
	return colID, oid[len(t.entry)+1:].Clone(), true
}

func (t *Table) Get(_ context.Context, oid OID) (Varbind, error) {
	colID, index, ok := t.parseInstance(oid)
	if !ok {
		if oid.HasPrefix(t.oid) {
			return Varbind{}, ErrNoSuchInstance
		}
		return Varbind{}, ErrNoSuchObject
	}
	col := t.columns[colID]
	if !col.Access.CanRead() {
		return Varbind{}, ErrNoSuchInstance
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	row, exists := t.rows[index.String()]
	if !exists {
		return Varbind{}, ErrNoSuchInstance
	}
	return Varbind{OID: oid.Clone(), Value: row.values[colID]}, nil
}

func (t *Table) Next(_ context.Context, oid OID) (Varbind, error) {
	instances := t.instances()
	i := sort.Search(len(instances), func(i int) bool {
		return instances[i].oid.Compare(oid) > 0
	})
	if i < len(instances) {
		return Varbind{OID: instances[i].oid, Value: instances[i].value}, nil
	}
	return Varbind{}, ErrEndOfMibView
}

func (t *Table) PrepareSet(_ context.Context, vb Varbind) (SetTransaction, error) {
	colID, index, ok := t.parseInstance(vb.OID)
	if !ok {
		return nil, moErr(ErrNoCreation, "%s is not a table instance", vb.OID)
	}
	col := t.columns[colID]
	if !col.Access.CanWrite() {
		return nil, moErr(ErrNotWritable, "column %d is %s", colID, col.Access)
	}
	if vb.Value.Kind != col.Kind {
		return nil, moErr(ErrWrongType, "column %d wants %s, got %s", colID, col.Kind, vb.Value.Kind)
	}
	if col.Validate != nil {
		if err := col.Validate(vb.Value); err != nil {
			var me *MOError
			if errors.As(err, &me) {
				return nil, me
			}
			return nil, moErr(ErrWrongValue, "%v", err)
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	key := index.String()
	row, exists := t.rows[key]
	tx := &tableTx{table: t, colID: colID, index: index, newVal: vb.Value, isRowStatus: col.IsRowStatus}

	if col.IsRowStatus {
		switch vb.Value.Int {
		case RowStatusDestroy:
			if !exists {
				return nil, moErr(ErrInconsistentValue, "cannot destroy non-existent row %s", index)
			}
			tx.oldRow = cloneRow(row)
			tx.destroy = true
			return tx, nil
		case RowStatusCreateAndGo, RowStatusCreateAndWait:
			if exists && !row.tentative {
				return nil, moErr(ErrInconsistentValue, "row %s already exists", index)
			}
			// A tentative row was created by a sibling varbind
			// earlier in this same SET; activating it is the
			// normal createAndGo flow regardless of varbind order.
			tx.createdRow = !exists
			// Create tentatively so sibling varbinds in the same SET
			// can address the row; Cleanup removes it if the SET
			// never commits.
			t.createRowLocked(index)
			status := int32(RowStatusActive)
			if vb.Value.Int == RowStatusCreateAndWait {
				status = RowStatusNotInService
			}
			tx.newVal = Integer32Value(status)
			return tx, nil
		case RowStatusActive, RowStatusNotInService:
			if !exists {
				return nil, moErr(ErrInconsistentValue, "row %s does not exist", index)
			}
		default:
			return nil, moErr(ErrWrongValue, "invalid RowStatus %d", vb.Value.Int)
		}
	}

	if !exists {
		if col.Access != ReadCreate {
			return nil, moErr(ErrNoCreation, "row %s does not exist", index)
		}
		tx.createdRow = true
		row = t.createRowLocked(index)
	}
	tx.oldVal = row.values[colID]
	return tx, nil
}

func (t *Table) createRowLocked(index OID) *tableRow {
	row := &tableRow{index: index.Clone(), values: make(map[uint32]Value), tentative: true}
	for id, col := range t.columns {
		row.values[id] = zeroValue(col.Kind)
	}
	t.rows[index.String()] = row
	t.dirty = true
	return row
}

func cloneRow(r *tableRow) *tableRow {
	c := &tableRow{index: r.index.Clone(), values: make(map[uint32]Value, len(r.values))}
	for k, v := range r.values {
		c.values[k] = v
	}
	return c
}

type tableTx struct {
	table       *Table
	colID       uint32
	index       OID
	oldVal      Value
	newVal      Value
	isRowStatus bool
	destroy     bool
	oldRow      *tableRow
	createdRow  bool
	committed   bool
}

func (tx *tableTx) Commit(context.Context) error {
	t := tx.table
	t.mu.Lock()
	defer t.mu.Unlock()
	key := tx.index.String()
	if tx.destroy {
		delete(t.rows, key)
	} else {
		row, ok := t.rows[key]
		if !ok {
			row = t.createRowLocked(tx.index)
		}
		row.values[tx.colID] = tx.newVal
		row.tentative = false
	}
	t.dirty = true
	tx.committed = true
	return nil
}

func (tx *tableTx) Undo(context.Context) error {
	if !tx.committed {
		return nil
	}
	t := tx.table
	t.mu.Lock()
	defer t.mu.Unlock()
	key := tx.index.String()
	switch {
	case tx.destroy && tx.oldRow != nil:
		t.rows[key] = cloneRow(tx.oldRow)
	case tx.createdRow:
		delete(t.rows, key)
	default:
		if row, ok := t.rows[key]; ok {
			row.values[tx.colID] = tx.oldVal
		}
	}
	t.dirty = true
	tx.committed = false
	return nil
}

func (tx *tableTx) Cleanup(context.Context) {
	// A tentatively created row that never committed must not leak.
	if tx.createdRow && !tx.committed {
		tx.table.DeleteRow(tx.index)
	}
}
