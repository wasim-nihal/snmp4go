package snmp4go

import (
	"context"
	"net/netip"
	"strings"
)

func (a *Agent) registerTargetMIBs() {
	// snmpTargetAddrTable (1.3.6.1.6.3.12.1.2)
	addrTable := MustOID("1.3.6.1.6.3.12.1.2")
	a.Register(&dynTable{
		base: addrTable, entry: addrTable.Append(1),
		columns: []dynColumn{{2, ReadCreate}, {3, ReadCreate}, {4, ReadCreate},
			{5, ReadCreate}, {6, ReadCreate}, {7, ReadCreate}, {8, ReadCreate}, {9, ReadCreate}},
		rows: func() []dynRow {
			a.targets.mu.RLock()
			defer a.targets.mu.RUnlock()
			var rows []dynRow
			for _, name := range sortedKeys(a.targets.addrs) {
				e := a.targets.addrs[name]
				rows = append(rows, dynRow{index: indexString(name), values: map[uint32]Value{
					2: OIDValue(transportDomain(e.network)),
					3: OctetStringValue(encodeTransportAddress(e.address)),
					4: Integer32Value(e.timeout),
					5: Integer32Value(e.retryCount),
					6: StringValue(e.tagList),
					7: StringValue(e.params),
					8: Integer32Value(e.storage),
					9: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: func(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
			name, err := parseNameIndex(index)
			if err != nil {
				return nil, err
			}
			return &funcTx{commit: func() error {
				a.targets.mu.Lock()
				defer a.targets.mu.Unlock()
				if colID == 9 && isDestroy(vb) {
					delete(a.targets.addrs, name)
					return nil
				}
				e := a.targets.addrs[name]
				if e == nil {
					e = &targetAddrEntry{name: name, network: "udp", timeout: 1500, storage: StorageVolatile}
					a.targets.addrs[name] = e
				}
				switch colID {
				case 2:
					if vb.Value.OID.Equal(oidTCPDomain) {
						e.network = "tcp"
					} else {
						e.network = "udp"
					}
				case 3:
					addr, err := decodeTransportAddress(vb.Value.Bytes)
					if err != nil {
						return moErr(ErrWrongValue, "%v", err)
					}
					e.address = addr
				case 4:
					e.timeout = vb.Value.Int
				case 5:
					e.retryCount = vb.Value.Int
				case 6:
					e.tagList = string(vb.Value.Bytes)
				case 7:
					e.params = string(vb.Value.Bytes)
				case 8:
					e.storage = vb.Value.Int
				}
				return nil
			}}, nil
		},
	})

	// snmpTargetParamsTable (1.3.6.1.6.3.12.1.3)
	paramsTable := MustOID("1.3.6.1.6.3.12.1.3")
	a.Register(&dynTable{
		base: paramsTable, entry: paramsTable.Append(1),
		columns: []dynColumn{{2, ReadCreate}, {3, ReadCreate}, {4, ReadCreate},
			{5, ReadCreate}, {6, ReadCreate}, {7, ReadCreate}},
		rows: func() []dynRow {
			a.targets.mu.RLock()
			defer a.targets.mu.RUnlock()
			var rows []dynRow
			for _, name := range sortedKeys(a.targets.params) {
				e := a.targets.params[name]
				rows = append(rows, dynRow{index: indexString(name), values: map[uint32]Value{
					2: Integer32Value(e.mpModel),
					3: Integer32Value(e.securityModel),
					4: StringValue(e.securityName),
					5: Integer32Value(int32(e.level) + 1),
					6: Integer32Value(e.storage),
					7: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: func(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
			name, err := parseNameIndex(index)
			if err != nil {
				return nil, err
			}
			return &funcTx{commit: func() error {
				a.targets.mu.Lock()
				defer a.targets.mu.Unlock()
				if colID == 7 && isDestroy(vb) {
					delete(a.targets.params, name)
					return nil
				}
				e := a.targets.params[name]
				if e == nil {
					e = &targetParamsEntry{name: name, storage: StorageVolatile}
					a.targets.params[name] = e
				}
				switch colID {
				case 2:
					e.mpModel = vb.Value.Int
				case 3:
					e.securityModel = vb.Value.Int
				case 4:
					e.securityName = string(vb.Value.Bytes)
				case 5:
					if vb.Value.Int >= 1 && vb.Value.Int <= 3 {
						e.level = SecurityLevel(vb.Value.Int - 1)
					}
				case 6:
					e.storage = vb.Value.Int
				}
				return nil
			}}, nil
		},
	})

	// snmpNotifyTable (1.3.6.1.6.3.13.1.1)
	notifyTable := MustOID("1.3.6.1.6.3.13.1.1")
	a.Register(&dynTable{
		base: notifyTable, entry: notifyTable.Append(1),
		columns: []dynColumn{{2, ReadCreate}, {3, ReadCreate}, {4, ReadCreate}, {5, ReadCreate}},
		rows: func() []dynRow {
			a.targets.mu.RLock()
			defer a.targets.mu.RUnlock()
			var rows []dynRow
			for _, name := range sortedKeys(a.targets.notify) {
				e := a.targets.notify[name]
				typ := int32(1) // trap
				if e.inform {
					typ = 2
				}
				rows = append(rows, dynRow{index: indexString(name), values: map[uint32]Value{
					2: StringValue(e.tag),
					3: Integer32Value(typ),
					4: Integer32Value(e.storage),
					5: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: func(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
			name, err := parseNameIndex(index)
			if err != nil {
				return nil, err
			}
			return &funcTx{commit: func() error {
				a.targets.mu.Lock()
				defer a.targets.mu.Unlock()
				if colID == 5 && isDestroy(vb) {
					delete(a.targets.notify, name)
					return nil
				}
				e := a.targets.notify[name]
				if e == nil {
					e = &notifyEntry{name: name, storage: StorageVolatile}
					a.targets.notify[name] = e
				}
				switch colID {
				case 2:
					e.tag = string(vb.Value.Bytes)
				case 3:
					e.inform = vb.Value.Int == 2
				case 4:
					e.storage = vb.Value.Int
				}
				return nil
			}}, nil
		},
	})

	// snmpNotifyFilterProfileTable (1.3.6.1.6.3.13.1.2): sparse
	// augmentation of snmpTargetAddrTable, indexed by addr name.
	profileTable := MustOID("1.3.6.1.6.3.13.1.2")
	a.Register(&dynTable{
		base: profileTable, entry: profileTable.Append(1),
		columns: []dynColumn{{1, ReadCreate}},
		rows: func() []dynRow {
			a.targets.mu.RLock()
			defer a.targets.mu.RUnlock()
			var rows []dynRow
			for _, name := range sortedKeys(a.targets.profiles) {
				rows = append(rows, dynRow{index: indexString(name), values: map[uint32]Value{
					1: StringValue(a.targets.profiles[name]),
				}})
			}
			return rows
		},
		prepare: func(_ context.Context, vb Varbind, _ uint32, index OID) (SetTransaction, error) {
			name, err := parseNameIndex(index)
			if err != nil {
				return nil, err
			}
			return &funcTx{commit: func() error {
				a.targets.mu.Lock()
				defer a.targets.mu.Unlock()
				a.targets.profiles[name] = string(vb.Value.Bytes)
				return nil
			}}, nil
		},
	})

	// snmpNotifyFilterTable (1.3.6.1.6.3.13.1.3)
	filterTable := MustOID("1.3.6.1.6.3.13.1.3")
	a.Register(&dynTable{
		base: filterTable, entry: filterTable.Append(1),
		columns: []dynColumn{{3, ReadCreate}, {4, ReadCreate}, {5, ReadCreate}, {6, ReadCreate}},
		rows: func() []dynRow {
			a.targets.mu.RLock()
			defer a.targets.mu.RUnlock()
			var rows []dynRow
			for _, key := range sortedKeys(a.targets.filters) {
				e := a.targets.filters[key]
				index := append(indexString(e.profile), e.subtree...)
				typ := int32(2)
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
		prepare: func(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
			profile, pos, err := parseIndexString(index, 0)
			if err != nil || pos >= len(index) {
				return nil, moErr(ErrInconsistentName, "bad snmpNotifyFilter index")
			}
			subtree := index[pos:].Clone()
			key := profile + "|" + subtree.String()
			return &funcTx{commit: func() error {
				a.targets.mu.Lock()
				defer a.targets.mu.Unlock()
				if colID == 6 && isDestroy(vb) {
					delete(a.targets.filters, key)
					return nil
				}
				e := a.targets.filters[key]
				if e == nil {
					e = &notifyFilterEntry{profile: profile, subtree: subtree, included: true, storage: StorageVolatile}
					a.targets.filters[key] = e
				}
				switch colID {
				case 3:
					e.mask = append([]byte(nil), vb.Value.Bytes...)
				case 4:
					e.included = vb.Value.Int == 1
				case 5:
					e.storage = vb.Value.Int
				}
				return nil
			}}, nil
		},
	})
}

func parseNameIndex(index OID) (string, error) {
	name, pos, err := parseIndexString(index, 0)
	if err != nil || pos != len(index) || name == "" {
		return "", moErr(ErrInconsistentName, "bad name index")
	}
	return name, nil
}

func isDestroy(vb Varbind) bool {
	return vb.Value.Kind == KindInteger32 && vb.Value.Int == RowStatusDestroy
}

// ---- SNMP-COMMUNITY-MIB ---------------------------------------------------

type communityEntry struct {
	index        string
	name         string
	securityName string
	contextName  string
	transportTag string
	storage      int32
	policy       ViewPolicy
}

func (a *Agent) registerCommunityMIB() {
	table := MustOID("1.3.6.1.6.3.18.1.1")
	a.Register(&dynTable{
		base: table, entry: table.Append(1),
		columns: []dynColumn{
			{2, ReadCreate}, {3, ReadCreate}, {4, ReadCreate},
			{5, ReadCreate}, {6, ReadCreate}, {7, ReadCreate}, {8, ReadCreate},
		},
		rows: func() []dynRow {
			a.stateMu.RLock()
			defer a.stateMu.RUnlock()
			var rows []dynRow
			for _, idx := range sortedKeys(a.communityRows) {
				e := a.communityRows[idx]
				rows = append(rows, dynRow{index: indexString(idx), values: map[uint32]Value{
					2: StringValue(e.name),
					3: StringValue(e.securityName),
					4: OctetStringValue(a.engineID),
					5: StringValue(e.contextName),
					6: StringValue(e.transportTag),
					7: Integer32Value(e.storage),
					8: Integer32Value(RowStatusActive),
				}})
			}
			return rows
		},
		prepare: a.prepareCommunitySet,
	})
	// snmpTrapAddress / snmpTrapCommunity (v1 trap translation).
	a.Register(
		NewScalar(MustOID("1.3.6.1.6.3.18.1.3"), ReadOnly, netip.Addr{},
			IPAddressValue, func(v Value) (netip.Addr, error) { return v.IP, nil },
			WithGetter(func(context.Context) (netip.Addr, error) {
				return netip.AddrFrom4([4]byte{}), nil
			})),
		StringScalar(MustOID("1.3.6.1.6.3.18.1.4"), ReadOnly, ""),
	)
}

func (a *Agent) prepareCommunitySet(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
	idx, err := parseNameIndex(index)
	if err != nil {
		return nil, err
	}
	return &funcTx{commit: func() error {
		a.stateMu.Lock()
		defer a.stateMu.Unlock()
		if colID == 8 && isDestroy(vb) {
			if e := a.communityRows[idx]; e != nil {
				delete(a.commNames, e.name)
				delete(a.communityRows, idx)
			}
			return nil
		}
		e := a.communityRows[idx]
		if e == nil {
			e = &communityEntry{index: idx, storage: StorageVolatile}
			a.communityRows[idx] = e
		}
		switch colID {
		case 2: // community name
			if e.name != "" {
				delete(a.commNames, e.name)
			}
			e.name = string(vb.Value.Bytes)
			if e.securityName == "" {
				e.securityName = e.name
			}
		case 3:
			e.securityName = string(vb.Value.Bytes)
		case 5:
			e.contextName = string(vb.Value.Bytes)
		case 6:
			e.transportTag = string(vb.Value.Bytes)
		case 7:
			e.storage = vb.Value.Int
		}
		if e.name != "" {
			a.commNames[e.name] = e
		}
		return nil
	}}, nil
}

var _ = strings.Fields
