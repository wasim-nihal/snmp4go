// Package mib parses SMIv1/SMIv2 MIB modules, resolves object OIDs,
// and generates Go managed objects for snmp4go agents. It also provides
// name<->OID resolution for managers.
package mib

import (
	snmp "github.com/wasim-nihal/snmp4go"
)

// Kind classifies a MIB definition.
type Kind string

const (
	KindObjectType   Kind = "OBJECT-TYPE"
	KindIdentity     Kind = "OBJECT-IDENTITY"
	KindModuleID     Kind = "MODULE-IDENTITY"
	KindNotification Kind = "NOTIFICATION-TYPE"
	KindTrap         Kind = "TRAP-TYPE"
	KindOID          Kind = "OBJECT IDENTIFIER"
	KindTextual      Kind = "TEXTUAL-CONVENTION"
	KindType         Kind = "TYPE"
	KindSequence     Kind = "SEQUENCE"
	KindGroup        Kind = "OBJECT-GROUP"
	KindCompliance   Kind = "MODULE-COMPLIANCE"
)

// Syntax is a parsed SMI syntax.
type Syntax struct {
	Name       string // base type name, e.g. Integer32, OCTET STRING, or a named type
	Enum       map[string]int64
	EnumOrd    []string
	SequenceOf string  // entry type name for SEQUENCE OF
	Fields     []Field // for SEQUENCE definitions
}

// Field is one column of a SEQUENCE (table entry).
type Field struct {
	Name   string
	Syntax Syntax
}

// Object is one named definition in a module.
type Object struct {
	Name        string
	Kind        Kind
	Syntax      Syntax
	Access      string // read-only, read-write, read-create, not-accessible, accessible-for-notify
	Status      string
	Description string
	Index       []string
	Augments    string
	Objects     []string // NOTIFICATION-TYPE OBJECTS / OBJECT-GROUP OBJECTS
	Parent      string   // parent symbol in ::= { parent arc }
	Arc         int64
	HasArc      bool
	OID         snmp.OID // resolved, if resolution succeeded
	Enterprise  string   // TRAP-TYPE ENTERPRISE
	TrapNumber  int64    // TRAP-TYPE value
}

// IsTable reports whether the object is a table (SEQUENCE OF).
func (o *Object) IsTable() bool { return o.Syntax.SequenceOf != "" }

// Module is one parsed MIB module.
type Module struct {
	Name    string
	Imports map[string]string // symbol -> source module
	Objects []*Object
	byName  map[string]*Object
}

// Lookup returns the named object, or nil.
func (m *Module) Lookup(name string) *Object {
	if m.byName == nil {
		m.byName = make(map[string]*Object)
		for _, o := range m.Objects {
			m.byName[o.Name] = o
		}
	}
	return m.byName[name]
}

// Tables returns the module's table objects.
func (m *Module) Tables() []*Object {
	var out []*Object
	for _, o := range m.Objects {
		if o.Kind == KindObjectType && o.IsTable() {
			out = append(out, o)
		}
	}
	return out
}

// EntryFor returns the entry object of a table, if present.
func (m *Module) EntryFor(table *Object) *Object {
	for _, o := range m.Objects {
		if o.Kind == KindObjectType && o.Parent == table.Name {
			return o
		}
	}
	return nil
}

// Columns returns the column objects of a table entry, in arc order.
func (m *Module) Columns(entry *Object) []*Object {
	var out []*Object
	for _, o := range m.Objects {
		if o.Kind == KindObjectType && o.Parent == entry.Name {
			out = append(out, o)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Arc < out[i].Arc {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// Scalars returns leaf OBJECT-TYPEs that are neither tables, entries
// nor columns.
func (m *Module) Scalars() []*Object {
	entries := map[string]bool{}
	for _, t := range m.Tables() {
		if e := m.EntryFor(t); e != nil {
			entries[e.Name] = true
		}
	}
	var out []*Object
	for _, o := range m.Objects {
		if o.Kind != KindObjectType || o.IsTable() || entries[o.Name] || entries[o.Parent] {
			continue
		}
		out = append(out, o)
	}
	return out
}

// Notifications returns NOTIFICATION-TYPE and TRAP-TYPE objects.
func (m *Module) Notifications() []*Object {
	var out []*Object
	for _, o := range m.Objects {
		if o.Kind == KindNotification || o.Kind == KindTrap {
			out = append(out, o)
		}
	}
	return out
}
