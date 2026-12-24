package mib

import (
	"fmt"
	"sort"
	"strings"

	snmp "github.com/wasim-nihal/snmp4go"
)

// Built-in well-known roots so modules resolve without loading the
// full standard MIB set.
var builtinRoots = map[string]snmp.OID{
	"iso":                 {1},
	"org":                 {1, 3},
	"dod":                 {1, 3, 6},
	"internet":            {1, 3, 6, 1},
	"directory":           {1, 3, 6, 1, 1},
	"mgmt":                {1, 3, 6, 1, 2},
	"mib-2":               {1, 3, 6, 1, 2, 1},
	"transmission":        {1, 3, 6, 1, 2, 1, 10},
	"experimental":        {1, 3, 6, 1, 3},
	"private":             {1, 3, 6, 1, 4},
	"enterprises":         {1, 3, 6, 1, 4, 1},
	"security":            {1, 3, 6, 1, 5},
	"snmpV2":              {1, 3, 6, 1, 6},
	"snmpDomains":         {1, 3, 6, 1, 6, 1},
	"snmpProxys":          {1, 3, 6, 1, 6, 2},
	"snmpModules":         {1, 3, 6, 1, 6, 3},
	"system":              {1, 3, 6, 1, 2, 1, 1},
	"interfaces":          {1, 3, 6, 1, 2, 1, 2},
	"snmp":                {1, 3, 6, 1, 2, 1, 11},
	"snmpTraps":           {1, 3, 6, 1, 6, 3, 1, 1, 5},
	"snmpFrameworkMIB":    {1, 3, 6, 1, 6, 3, 10},
	"snmpMPDMIB":          {1, 3, 6, 1, 6, 3, 11},
	"snmpTargetMIB":       {1, 3, 6, 1, 6, 3, 12},
	"snmpNotificationMIB": {1, 3, 6, 1, 6, 3, 13},
	"snmpUsmMIB":          {1, 3, 6, 1, 6, 3, 15},
	"snmpVacmMIB":         {1, 3, 6, 1, 6, 3, 16},
	"snmpCommunityMIB":    {1, 3, 6, 1, 6, 3, 18},
}

// Registry holds several modules and resolves names and OIDs
// across them.
type Registry struct {
	modules []*Module
	byName  map[string]*Object
}

// NewRegistry creates a registry from parsed modules, resolving
// every object's OID.
func NewRegistry(modules ...*Module) *Registry {
	r := &Registry{byName: make(map[string]*Object)}
	for _, m := range modules {
		r.Add(m)
	}
	return r
}

// Add adds a module and re-resolves.
func (r *Registry) Add(m *Module) {
	r.modules = append(r.modules, m)
	for _, o := range m.Objects {
		r.byName[o.Name] = o
	}
	r.resolveAll()
}

// Modules returns the loaded modules.
func (r *Registry) Modules() []*Module { return r.modules }

// Lookup returns the object with the given name.
func (r *Registry) Lookup(name string) *Object { return r.byName[name] }

// OID returns the resolved OID for a name.
func (r *Registry) OID(name string) (snmp.OID, bool) {
	if o := r.byName[name]; o != nil && o.OID != nil {
		return o.OID, true
	}
	if oid, ok := builtinRoots[name]; ok {
		return oid, true
	}
	return nil, false
}

// Name returns the longest known name for an OID and the remaining
// suffix, e.g. sysDescr + .0.
func (r *Registry) Name(oid snmp.OID) (string, snmp.OID) {
	best := ""
	var bestOID snmp.OID
	consider := func(name string, o snmp.OID) {
		if o != nil && oid.HasPrefix(o) && len(o) > len(bestOID) {
			best, bestOID = name, o
		}
	}
	for name, o := range r.byName {
		consider(name, o.OID)
	}
	for name, o := range builtinRoots {
		consider(name, o)
	}
	if best == "" {
		return "", oid
	}
	return best, oid[len(bestOID):]
}

// Format renders an OID as name.suffix when known.
func (r *Registry) Format(oid snmp.OID) string {
	name, suffix := r.Name(oid)
	if name == "" {
		return oid.String()
	}
	if len(suffix) == 0 {
		return name
	}
	parts := make([]string, len(suffix))
	for i, arc := range suffix {
		parts[i] = fmt.Sprint(arc)
	}
	return name + "." + strings.Join(parts, ".")
}

// ParseOID parses "sysDescr.0", "1.3.6.1.2.1.1.1.0" or a bare name.
func (r *Registry) ParseOID(s string) (snmp.OID, error) {
	if oid, err := snmp.ParseOID(s); err == nil {
		return oid, nil
	}
	// Split name from numeric suffix.
	name := s
	var suffix []uint32
	for {
		i := strings.LastIndexByte(name, '.')
		if i < 0 {
			break
		}
		var n uint32
		if _, err := fmt.Sscan(name[i+1:], &n); err != nil {
			break
		}
		suffix = append([]uint32{n}, suffix...)
		name = name[:i]
		if _, ok := r.OID(name); ok {
			break
		}
	}
	base, ok := r.OID(name)
	if !ok {
		return nil, fmt.Errorf("unknown MIB name %q", s)
	}
	return append(base.Clone(), suffix...), nil
}

func (r *Registry) resolveAll() {
	// Iterate to a fixed point: parents may be defined later or in
	// another module.
	for changed := true; changed; {
		changed = false
		for _, m := range r.modules {
			for _, o := range m.Objects {
				if o.OID != nil || !o.HasArc {
					continue
				}
				parentOID, ok := r.OID(o.Parent)
				if !ok {
					continue
				}
				o.OID = parentOID.Append(uint32(o.Arc))
				changed = true
			}
		}
	}
	// TRAP-TYPE: OID is enterprise.0.trapNumber.
	for _, m := range r.modules {
		for _, o := range m.Objects {
			if o.Kind == KindTrap && o.OID == nil {
				if ent, ok := r.OID(o.Enterprise); ok {
					o.OID = ent.Append(0, uint32(o.TrapNumber))
				}
			}
		}
	}
}

// Unresolved returns objects whose OID could not be resolved,
// usually because a parent module was not loaded.
func (r *Registry) Unresolved() []string {
	var out []string
	for _, m := range r.modules {
		for _, o := range m.Objects {
			if o.HasArc && o.OID == nil {
				out = append(out, o.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ResolveSyntax follows named types to a base SMI type name,
// returning the base name and any enumeration found on the way.
func (r *Registry) ResolveSyntax(syn Syntax) (string, map[string]int64, []string) {
	enum, ord := syn.Enum, syn.EnumOrd
	name := syn.Name
	for depth := 0; depth < 16; depth++ {
		if isBaseType(name) {
			return name, enum, ord
		}
		obj := r.byName[name]
		if obj == nil {
			return name, enum, ord
		}
		if enum == nil && obj.Syntax.Enum != nil {
			enum, ord = obj.Syntax.Enum, obj.Syntax.EnumOrd
		}
		name = obj.Syntax.Name
		if name == "" {
			return syn.Name, enum, ord
		}
	}
	return name, enum, ord
}

func isBaseType(name string) bool {
	switch name {
	case "INTEGER", "Integer32", "Unsigned32", "Counter32", "Counter64",
		"Gauge32", "TimeTicks", "OCTET STRING", "OBJECT IDENTIFIER",
		"IpAddress", "Opaque", "BITS", "DisplayString", "PhysAddress",
		"MacAddress", "DateAndTime", "RowStatus", "StorageType",
		"TruthValue", "TestAndIncr", "AutonomousType", "VariablePointer",
		"RowPointer", "SnmpAdminString", "SnmpEngineID", "TimeStamp",
		"NetworkAddress", "SEQUENCE OF", "SEQUENCE":
		return true
	}
	return false
}
