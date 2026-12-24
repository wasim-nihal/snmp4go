package snmp4go

// SNMP-USER-BASED-SM-MIB (RFC 3414 section 5): usmStats counters,
// usmUserSpinLock and usmUserTable. Users can be created by cloning
// an existing user (the RFC procedure), destroyed, and have their
// auth/priv protocols changed. KeyChange is not yet implemented:
// SETs to the key-change columns return inconsistentValue.

import (
	"context"
	"fmt"
	"sort"
)

// Protocol OIDs (RFC 3411 registration points, RFC 3414/3826/7860).
func authProtocolOID(p AuthProtocol) OID {
	base := MustOID("1.3.6.1.6.3.10.1.1")
	switch p {
	case AuthMD5:
		return base.Append(2)
	case AuthSHA1:
		return base.Append(3)
	case AuthSHA224:
		return base.Append(4)
	case AuthSHA256:
		return base.Append(5)
	case AuthSHA384:
		return base.Append(6)
	case AuthSHA512:
		return base.Append(7)
	default:
		return base.Append(1)
	}
}

func authProtocolFromOID(oid OID) (AuthProtocol, bool) {
	for _, p := range []AuthProtocol{AuthNone, AuthMD5, AuthSHA1, AuthSHA224, AuthSHA256, AuthSHA384, AuthSHA512} {
		if authProtocolOID(p).Equal(oid) {
			return p, true
		}
	}
	return AuthNone, false
}

func privProtocolOID(p PrivProtocol) OID {
	base := MustOID("1.3.6.1.6.3.10.1.2")
	switch p {
	case PrivDES:
		return base.Append(2)
	case PrivAES128:
		return base.Append(4)
	case PrivAES192:
		return base.Append(5)
	case PrivAES256:
		return base.Append(6)
	default:
		return base.Append(1)
	}
}

func privProtocolFromOID(oid OID) (PrivProtocol, bool) {
	for _, p := range []PrivProtocol{PrivNone, PrivDES, PrivAES128, PrivAES192, PrivAES256} {
		if privProtocolOID(p).Equal(oid) {
			return p, true
		}
	}
	return PrivNone, false
}

func (a *Agent) registerUSMMIB() {
	// usmStats counters share OIDs with the Report counter varbinds
	// (which carry a trailing .0 instance suffix).
	for _, counter := range []OID{
		OIDUsmUnsupportedSecLevels, OIDUsmNotInTimeWindows,
		OIDUsmUnknownUserNames, OIDUsmUnknownEngineIDs,
		OIDUsmWrongDigests, OIDUsmDecryptionErrors,
	} {
		a.Register(a.counterScalar(counter.Parent()))
	}
	a.Register(&spinLock{oid: MustOID("1.3.6.1.6.3.15.1.2.1")})

	tableOID := MustOID("1.3.6.1.6.3.15.1.2.2")
	a.Register(&dynTable{
		base:  tableOID,
		entry: tableOID.Append(1),
		columns: []dynColumn{
			{3, ReadOnly},    // usmUserSecurityName
			{4, ReadCreate},  // usmUserCloneFrom
			{5, ReadCreate},  // usmUserAuthProtocol
			{6, ReadCreate},  // usmUserAuthKeyChange
			{7, ReadCreate},  // usmUserOwnAuthKeyChange
			{8, ReadCreate},  // usmUserPrivProtocol
			{9, ReadCreate},  // usmUserPrivKeyChange
			{10, ReadCreate}, // usmUserOwnPrivKeyChange
			{11, ReadCreate}, // usmUserPublic
			{12, ReadCreate}, // usmUserStorageType
			{13, ReadCreate}, // usmUserStatus
		},
		rows: func() []dynRow {
			a.stateMu.RLock()
			defer a.stateMu.RUnlock()
			names := make([]string, 0, len(a.users))
			for name := range a.users {
				names = append(names, name)
			}
			sort.Strings(names)
			rows := make([]dynRow, 0, len(names))
			for _, name := range names {
				u := a.users[name]
				index := append(indexBytes(a.engineID), indexString(name)...)
				storage := a.userStorage[name]
				if storage == 0 {
					storage = StorageNonVolatile
				}
				rows = append(rows, dynRow{
					index: index,
					values: map[uint32]Value{
						3:  StringValue(name),
						4:  OIDValue(MustOID("0.0")),
						5:  OIDValue(authProtocolOID(u.AuthProtocol)),
						6:  OctetStringValue(nil),
						7:  OctetStringValue(nil),
						8:  OIDValue(privProtocolOID(u.PrivProtocol)),
						9:  OctetStringValue(nil),
						10: OctetStringValue(nil),
						11: StringValue(a.userPublic[name]),
						12: Integer32Value(storage),
						13: Integer32Value(RowStatusActive),
					},
				})
			}
			return rows
		},
		prepare: a.prepareUsmUserSet,
	})
}

// parseUsmUserIndex decodes {engineID, userName} from a row index.
func parseUsmUserIndex(index OID) (engineID []byte, name string, err error) {
	engineID, pos, err := parseIndexBytes(index, 0)
	if err != nil {
		return nil, "", err
	}
	name, pos, err = parseIndexString(index, pos)
	if err != nil {
		return nil, "", err
	}
	if pos != len(index) {
		return nil, "", fmt.Errorf("trailing index arcs")
	}
	return engineID, name, nil
}

func (a *Agent) prepareUsmUserSet(_ context.Context, vb Varbind, colID uint32, index OID) (SetTransaction, error) {
	engineID, name, err := parseUsmUserIndex(index)
	if err != nil {
		return nil, moErr(ErrInconsistentName, "bad usmUser index: %v", err)
	}
	if !bytesEqual(engineID, a.engineID) {
		return nil, moErr(ErrInconsistentValue, "usmUserEngineID is not this engine")
	}
	if name == "" || len(name) > 32 {
		return nil, moErr(ErrWrongLength, "user name must be 1..32 octets")
	}

	switch colID {
	case 6, 7, 9, 10: // KeyChange columns
		return nil, moErr(ErrInconsistentValue, "KeyChange is not yet implemented")
	case 13: // usmUserStatus
		if vb.Value.Kind != KindInteger32 {
			return nil, moErr(ErrWrongType, "RowStatus wants Integer32")
		}
		return a.prepareUserRowStatus(name, vb.Value.Int)
	case 4: // usmUserCloneFrom: RowPointer to a usmUserEntry instance
		if vb.Value.Kind != KindOID {
			return nil, moErr(ErrWrongType, "cloneFrom wants an OID")
		}
		return a.prepareUserClone(name, vb.Value.OID)
	case 5, 8: // auth/priv protocol
		if vb.Value.Kind != KindOID {
			return nil, moErr(ErrWrongType, "protocol wants an OID")
		}
		return a.prepareUserProtocol(name, colID, vb.Value.OID)
	case 11: // usmUserPublic
		if vb.Value.Kind != KindOctetString {
			return nil, moErr(ErrWrongType, "public wants OctetString")
		}
		old := a.userPublic[name]
		return &funcTx{
			commit: func() error {
				a.stateMu.Lock()
				defer a.stateMu.Unlock()
				if _, ok := a.users[name]; !ok {
					return moErr(ErrCommitFailed, "user %q does not exist", name)
				}
				a.userPublic[name] = string(vb.Value.Bytes)
				return nil
			},
			undo: func() error {
				a.stateMu.Lock()
				defer a.stateMu.Unlock()
				a.userPublic[name] = old
				return nil
			},
		}, nil
	case 12: // storage type
		if vb.Value.Kind != KindInteger32 || vb.Value.Int < 1 || vb.Value.Int > 5 {
			return nil, moErr(ErrWrongValue, "bad StorageType")
		}
		return &funcTx{commit: func() error {
			a.stateMu.Lock()
			defer a.stateMu.Unlock()
			a.userStorage[name] = vb.Value.Int
			return nil
		}}, nil
	default:
		return nil, moErr(ErrNotWritable, "column %d", colID)
	}
}

func (a *Agent) prepareUserRowStatus(name string, status int32) (SetTransaction, error) {
	a.stateMu.RLock()
	_, exists := a.users[name]
	a.stateMu.RUnlock()
	switch status {
	case RowStatusCreateAndGo, RowStatusCreateAndWait:
		if exists {
			return nil, moErr(ErrInconsistentValue, "user %q already exists", name)
		}
		// Create tentatively (noAuthNoPriv until cloned/configured)
		// so sibling varbinds in the same SET can address the row.
		a.stateMu.Lock()
		a.users[name] = &User{Name: name}
		a.userStorage[name] = StorageVolatile
		a.stateMu.Unlock()
		committed := false
		return &funcTx{
			commit: func() error { committed = true; return nil },
			undo: func() error {
				a.stateMu.Lock()
				defer a.stateMu.Unlock()
				delete(a.users, name)
				return nil
			},
			cleanup: func() {
				if !committed {
					a.stateMu.Lock()
					defer a.stateMu.Unlock()
					delete(a.users, name)
				}
			},
		}, nil
	case RowStatusDestroy:
		if !exists {
			return nil, moErr(ErrInconsistentValue, "user %q does not exist", name)
		}
		a.stateMu.RLock()
		old := a.users[name]
		a.stateMu.RUnlock()
		return &funcTx{
			commit: func() error {
				a.stateMu.Lock()
				defer a.stateMu.Unlock()
				delete(a.users, name)
				return nil
			},
			undo: func() error {
				a.stateMu.Lock()
				defer a.stateMu.Unlock()
				a.users[name] = old
				return nil
			},
		}, nil
	case RowStatusActive, RowStatusNotInService:
		if !exists {
			return nil, moErr(ErrInconsistentValue, "user %q does not exist", name)
		}
		return &funcTx{}, nil
	default:
		return nil, moErr(ErrWrongValue, "invalid RowStatus %d", status)
	}
}

func (a *Agent) prepareUserClone(name string, pointer OID) (SetTransaction, error) {
	// Pointer is an instance OID of usmUserEntry, or 0.0 for none.
	entry := MustOID("1.3.6.1.6.3.15.1.2.2.1")
	if pointer.Equal(MustOID("0.0")) {
		return &funcTx{}, nil
	}
	if !pointer.HasPrefix(entry) || len(pointer) <= len(entry)+1 {
		return nil, moErr(ErrWrongValue, "cloneFrom must point at a usmUserEntry")
	}
	_, sourceName, err := parseUsmUserIndex(pointer[len(entry)+1:])
	if err != nil {
		return nil, moErr(ErrWrongValue, "bad cloneFrom pointer: %v", err)
	}
	a.stateMu.RLock()
	source, ok := a.users[sourceName]
	a.stateMu.RUnlock()
	if !ok {
		return nil, moErr(ErrInconsistentValue, "clone source user %q does not exist", sourceName)
	}
	clone := *source
	clone.Name = name
	return &funcTx{commit: func() error {
		a.stateMu.Lock()
		defer a.stateMu.Unlock()
		if _, ok := a.users[name]; !ok {
			return moErr(ErrCommitFailed, "user %q does not exist (create it in the same SET)", name)
		}
		copied := clone
		a.users[name] = &copied
		// Cloning also maps the new user into the source user's
		// VACM group, so the cloned user is usable immediately.
		a.vacm.mu.Lock()
		if src := a.vacm.groups[groupKey(SecurityModelUSM, sourceName)]; src != nil {
			a.vacm.groups[groupKey(SecurityModelUSM, name)] = &vacmGroupEntry{
				securityModel: SecurityModelUSM, securityName: name,
				group: src.group, storage: StorageVolatile,
			}
		}
		a.vacm.mu.Unlock()
		return nil
	}}, nil
}

func (a *Agent) prepareUserProtocol(name string, colID uint32, oid OID) (SetTransaction, error) {
	return &funcTx{commit: func() error {
		a.stateMu.Lock()
		defer a.stateMu.Unlock()
		u, ok := a.users[name]
		if !ok {
			return moErr(ErrCommitFailed, "user %q does not exist", name)
		}
		updated := *u
		if colID == 5 {
			p, ok := authProtocolFromOID(oid)
			if !ok {
				return moErr(ErrWrongValue, "unknown auth protocol %s", oid)
			}
			updated.AuthProtocol = p
		} else {
			p, ok := privProtocolFromOID(oid)
			if !ok {
				return moErr(ErrWrongValue, "unknown priv protocol %s", oid)
			}
			updated.PrivProtocol = p
		}
		a.users[name] = &updated
		return nil
	}}, nil
}
