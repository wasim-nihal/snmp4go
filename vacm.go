package snmp4go

// SNMP-VIEW-BASED-ACM-MIB (RFC 3415) and the VACM access-control
// store behind it. The store is the agent's live policy: programmatic
// ViewPolicy configuration is translated into VACM groups, access
// entries and view-tree families at startup, and SETs to the VACM
// tables mutate the same store, so remote configuration takes effect
// immediately.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

type vacmGroupEntry struct {
	securityModel int32
	securityName  string
	group         string
	storage       int32
}

type vacmAccessEntry struct {
	group         string
	contextPrefix string
	contextMatch  int32 // 1 = exact, 2 = prefix
	securityModel int32 // 0 = any
	level         SecurityLevel
	readView      string
	writeView     string
	notifyView    string
	storage       int32
}

type vacmViewEntry struct {
	viewName string
	subtree  OID
	mask     []byte
	included bool
	storage  int32
}

type vacmStore struct {
	mu     sync.RWMutex
	groups map[string]*vacmGroupEntry  // model|name
	access map[string]*vacmAccessEntry // group|ctx|model|level
	views  map[string]*vacmViewEntry   // view|subtree
}

func newVacmStore() *vacmStore {
	return &vacmStore{
		groups: make(map[string]*vacmGroupEntry),
		access: make(map[string]*vacmAccessEntry),
		views:  make(map[string]*vacmViewEntry),
	}
}

func groupKey(model int32, name string) string { return fmt.Sprintf("%d|%s", model, name) }
func accessKey(e *vacmAccessEntry) string {
	return fmt.Sprintf("%s|%s|%d|%d", e.group, e.contextPrefix, e.securityModel, e.level)
}
func viewKey(name string, subtree OID) string { return name + "|" + subtree.String() }

// addPolicy translates a programmatic ViewPolicy into VACM entries.
func (s *vacmStore) addPolicy(group string, models []int32, securityName string,
	levels []SecurityLevel, policy ViewPolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, model := range models {
		s.groups[groupKey(model, securityName)] = &vacmGroupEntry{
			securityModel: model, securityName: securityName,
			group: group, storage: StorageNonVolatile,
		}
	}
	readView := group + "-read"
	writeView := group + "-write"
	s.addViewLocked(readView, policy.Read)
	s.addViewLocked(writeView, policy.Write)
	for _, level := range levels {
		e := &vacmAccessEntry{
			group: group, contextPrefix: "", contextMatch: 2,
			securityModel: 0, level: level,
			readView: readView, writeView: writeView, notifyView: readView,
			storage: StorageNonVolatile,
		}
		s.access[accessKey(e)] = e
	}
}

func (s *vacmStore) addViewLocked(name string, view View) {
	included := view.Included
	if view.All {
		included = append([]OID{MustOID("1.3.6.1")}, included...)
	}
	for _, subtree := range included {
		s.views[viewKey(name, subtree)] = &vacmViewEntry{
			viewName: name, subtree: subtree.Clone(), included: true,
			storage: StorageNonVolatile,
		}
	}
	for _, subtree := range view.Excluded {
		s.views[viewKey(name, subtree)] = &vacmViewEntry{
			viewName: name, subtree: subtree.Clone(), included: false,
			storage: StorageNonVolatile,
		}
	}
}

// allowed is the RFC 3415 isAccessAllowed procedure.
func (s *vacmStore) allowed(req RequestInfo, oid OID, write bool) bool {
	model := int32(req.Version)
	if req.Version == Version2c {
		model = SecurityModelSNMPv2c
	} else if req.Version == Version1 {
		model = SecurityModelSNMPv1
	} else {
		model = SecurityModelUSM
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	groupEntry := s.groups[groupKey(model, req.SecurityName)]
	if groupEntry == nil {
		groupEntry = s.groups[groupKey(0, req.SecurityName)]
	}
	if groupEntry == nil {
		return false
	}

	// Select the access entry: longest matching context prefix,
	// exact security model preferred over "any", highest level not
	// above the request's level.
	var best *vacmAccessEntry
	bestScore := -1
	for _, e := range s.access {
		if e.group != groupEntry.group {
			continue
		}
		if e.securityModel != 0 && e.securityModel != model {
			continue
		}
		if e.level > req.Level {
			continue
		}
		ctxOK := false
		if e.contextMatch == 1 {
			ctxOK = e.contextPrefix == req.ContextName
		} else {
			ctxOK = strings.HasPrefix(req.ContextName, e.contextPrefix)
		}
		if !ctxOK {
			continue
		}
		score := len(e.contextPrefix)*100 + int(e.level)*2
		if e.securityModel == model {
			score++
		}
		if score > bestScore {
			best, bestScore = e, score
		}
	}
	if best == nil {
		return false
	}
	viewName := best.readView
	if write {
		viewName = best.writeView
	}
	if viewName == "" {
		return false
	}
	return s.viewAllowsLocked(viewName, oid)
}

func (s *vacmStore) viewAllowsLocked(viewName string, oid OID) bool {
	bestLen := -1
	allowed := false
	for _, e := range s.views {
		if e.viewName != viewName {
			continue
		}
		if !subtreeMatches(e.subtree, e.mask, oid) {
			continue
		}
		if len(e.subtree) > bestLen || (len(e.subtree) == bestLen && !e.included) {
			bestLen = len(e.subtree)
			allowed = e.included
		}
	}
	return allowed
}

// subtreeMatches implements the VACM view family match with mask:
// arcs where the mask bit is 1 must match; a short mask is extended
// with ones (RFC 3415 section 2.4).
func subtreeMatches(subtree OID, mask []byte, oid OID) bool {
	if len(oid) < len(subtree) {
		// The OID is an ancestor of the subtree; allow it so GETNEXT
		// can descend into the view.
		return subtree.HasPrefix(oid)
	}
	for i, arc := range subtree {
		if maskBit(mask, i) && oid[i] != arc {
			return false
		}
	}
	return true
}

func maskBit(mask []byte, i int) bool {
	if len(mask) == 0 {
		return true
	}
	byteIdx := i / 8
	if byteIdx >= len(mask) {
		return true
	}
	return mask[byteIdx]&(0x80>>uint(i%8)) != 0
}

// ---- MIB tables -----------------------------------------------------------

func (a *Agent) registerVacmMIB() {
	// vacmContextTable (read-only): one row per context.
	contextTable := MustOID("1.3.6.1.6.3.16.1.1")
	a.Register(&dynTable{
		base: contextTable, entry: contextTable.Append(1),
		columns: []dynColumn{{1, ReadOnly}},
		rows: func() []dynRow {
			a.mu.RLock()
			names := make([]string, 0, len(a.contexts))
			for name := range a.contexts {
				names = append(names, name)
			}
			a.mu.RUnlock()
			sort.Strings(names)
			rows := make([]dynRow, len(names))
			for i, name := range names {
				rows[i] = dynRow{
					index:  indexString(name),
					values: map[uint32]Value{1: StringValue(name)},
				}
			}
			return rows
		},
	})

	// vacmSecurityToGroupTable
	groupTable := MustOID("1.3.6.1.6.3.16.1.2")
	a.Register(&dynTable{
		base: groupTable, entry: groupTable.Append(1),
		columns: []dynColumn{{3, ReadCreate}, {4, ReadCreate}, {5, ReadCreate}},
		rows: func() []dynRow {
			a.vacm.mu.RLock()
			defer a.vacm.mu.RUnlock()
			var rows []dynRow
			for _, e := range a.vacm.groups {
				index := append(OID{uint32(e.securityModel)}, indexString(e.securityName)...)
				rows = append(rows, dynRow{index: index, values: map[uint32]Value{
					3: StringValue(e.group),
					4: Integer32Value(e.storage),
					5: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: a.prepareVacmGroupSet,
	})

	// vacmAccessTable
	accessTable := MustOID("1.3.6.1.6.3.16.1.4")
	a.Register(&dynTable{
		base: accessTable, entry: accessTable.Append(1),
		columns: []dynColumn{
			{4, ReadCreate}, {5, ReadCreate}, {6, ReadCreate},
			{7, ReadCreate}, {8, ReadCreate}, {9, ReadCreate},
		},
		rows: func() []dynRow {
			a.vacm.mu.RLock()
			defer a.vacm.mu.RUnlock()
			var rows []dynRow
			for _, e := range a.vacm.access {
				index := indexString(e.group)
				index = append(index, indexString(e.contextPrefix)...)
				index = append(index, uint32(e.securityModel), uint32(e.level)+1)
				rows = append(rows, dynRow{index: index, values: map[uint32]Value{
					4: Integer32Value(e.contextMatch),
					5: StringValue(e.readView),
					6: StringValue(e.writeView),
					7: StringValue(e.notifyView),
					8: Integer32Value(e.storage),
					9: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: a.prepareVacmAccessSet,
	})

	// vacmViewSpinLock + vacmViewTreeFamilyTable
	a.Register(&spinLock{oid: MustOID("1.3.6.1.6.3.16.1.5.1")})
	viewTable := MustOID("1.3.6.1.6.3.16.1.5.2")
	a.Register(&dynTable{
		base: viewTable, entry: viewTable.Append(1),
		columns: []dynColumn{{3, ReadCreate}, {4, ReadCreate}, {5, ReadCreate}, {6, ReadCreate}},
		rows: func() []dynRow {
			a.vacm.mu.RLock()
			defer a.vacm.mu.RUnlock()
			var rows []dynRow
			for _, e := range a.vacm.views {
				index := append(indexString(e.viewName), e.subtree...)
				typ := int32(2) // excluded
				if e.included {
					typ = 1
				}
				rows = append(rows, dynRow{index: index, values: map[uint32]Value{
					3: OctetStringValue(e.mask),
					4: Integer32Value(typ),
					5: Integer32Value(e.storage),
					6: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: a.prepareVacmViewSet,
	})
}

func (a *Agent) prepareVacmGroupSet(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
	if len(index) < 2 {
		return nil, moErr(ErrInconsistentName, "bad vacmSecurityToGroup index")
	}
	model := int32(index[0])
	name, pos, err := parseIndexString(index, 1)
	if err != nil || pos != len(index) {
		return nil, moErr(ErrInconsistentName, "bad vacmSecurityToGroup index")
	}
	key := groupKey(model, name)
	return &funcTx{commit: func() error {
		a.vacm.mu.Lock()
		defer a.vacm.mu.Unlock()
		switch colID {
		case 3: // group name: creates the row if absent
			if vb.Value.Kind != KindOctetString {
				return moErr(ErrWrongType, "group name wants OctetString")
			}
			e := a.vacm.groups[key]
			if e == nil {
				e = &vacmGroupEntry{securityModel: model, securityName: name, storage: StorageVolatile}
				a.vacm.groups[key] = e
			}
			e.group = string(vb.Value.Bytes)
		case 4:
			if e := a.vacm.groups[key]; e != nil && vb.Value.Kind == KindInteger32 {
				e.storage = vb.Value.Int
			}
		case 5:
			if vb.Value.Kind != KindInteger32 {
				return moErr(ErrWrongType, "RowStatus wants Integer32")
			}
			switch vb.Value.Int {
			case RowStatusDestroy:
				delete(a.vacm.groups, key)
			case RowStatusCreateAndGo, RowStatusCreateAndWait:
				if _, ok := a.vacm.groups[key]; ok {
					return moErr(ErrInconsistentValue, "row already exists")
				}
				a.vacm.groups[key] = &vacmGroupEntry{
					securityModel: model, securityName: name, storage: StorageVolatile,
				}
			}
		}
		return nil
	}}, nil
}

func parseVacmAccessIndex(index OID) (group, ctxPrefix string, model int32, level SecurityLevel, err error) {
	group, pos, err := parseIndexString(index, 0)
	if err != nil {
		return
	}
	ctxPrefix, pos, err = parseIndexString(index, pos)
	if err != nil {
		return
	}
	if pos+2 != len(index) {
		err = fmt.Errorf("bad vacmAccess index length")
		return
	}
	model = int32(index[pos])
	level = SecurityLevel(index[pos+1] - 1)
	if level > AuthPriv {
		err = fmt.Errorf("bad security level in index")
	}
	return
}

func (a *Agent) prepareVacmAccessSet(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
	group, ctxPrefix, model, level, err := parseVacmAccessIndex(index)
	if err != nil {
		return nil, moErr(ErrInconsistentName, "%v", err)
	}
	probe := &vacmAccessEntry{group: group, contextPrefix: ctxPrefix, securityModel: model, level: level}
	key := accessKey(probe)
	return &funcTx{commit: func() error {
		a.vacm.mu.Lock()
		defer a.vacm.mu.Unlock()
		e := a.vacm.access[key]
		if colID == 9 && vb.Value.Kind == KindInteger32 && vb.Value.Int == RowStatusDestroy {
			delete(a.vacm.access, key)
			return nil
		}
		if e == nil {
			e = probe
			e.contextMatch = 1
			e.storage = StorageVolatile
			a.vacm.access[key] = e
		}
		switch colID {
		case 4:
			if vb.Value.Kind == KindInteger32 && (vb.Value.Int == 1 || vb.Value.Int == 2) {
				e.contextMatch = vb.Value.Int
			}
		case 5:
			e.readView = string(vb.Value.Bytes)
		case 6:
			e.writeView = string(vb.Value.Bytes)
		case 7:
			e.notifyView = string(vb.Value.Bytes)
		case 8:
			if vb.Value.Kind == KindInteger32 {
				e.storage = vb.Value.Int
			}
		}
		return nil
	}}, nil
}

func (a *Agent) prepareVacmViewSet(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
	viewName, pos, err := parseIndexString(index, 0)
	if err != nil || pos >= len(index) {
		return nil, moErr(ErrInconsistentName, "bad vacmViewTreeFamily index")
	}
	subtree := index[pos:].Clone()
	if err := subtree.Validate(); err != nil {
		return nil, moErr(ErrInconsistentName, "bad view subtree: %v", err)
	}
	key := viewKey(viewName, subtree)
	return &funcTx{commit: func() error {
		a.vacm.mu.Lock()
		defer a.vacm.mu.Unlock()
		e := a.vacm.views[key]
		if colID == 6 && vb.Value.Kind == KindInteger32 && vb.Value.Int == RowStatusDestroy {
			delete(a.vacm.views, key)
			return nil
		}
		if e == nil {
			e = &vacmViewEntry{viewName: viewName, subtree: subtree, included: true, storage: StorageVolatile}
			a.vacm.views[key] = e
		}
		switch colID {
		case 3:
			e.mask = append([]byte(nil), vb.Value.Bytes...)
		case 4:
			if vb.Value.Kind == KindInteger32 {
				e.included = vb.Value.Int == 1
			}
		case 5:
			if vb.Value.Kind == KindInteger32 {
				e.storage = vb.Value.Int
			}
		}
		return nil
	}}, nil
}
