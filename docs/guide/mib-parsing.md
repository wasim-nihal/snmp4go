# MIB parsing

The `mib` package (`github.com/wasim-nihal/snmp4go/mib`) parses textual
SMIv1/SMIv2 MIB modules, resolves object OIDs across modules, and
provides name↔OID resolution. It is the foundation for
[code generation](mib-codegen.md), and is also useful on its own:
in managers (turn `ifInOctets.3` into an OID, render walk output
with names) and in your own tooling.

## Parsing and resolving

```go
package main

import (
	"fmt"
	"log"

	"github.com/wasim-nihal/snmp4go/mib"
)

func main() {
	mod, err := mib.ParseFile("EXAMPLE-MIB.mib")
	if err != nil {
		log.Fatal(err)
	}
	reg := mib.NewRegistry(mod)
	if unresolved := reg.Unresolved(); len(unresolved) > 0 {
		log.Printf("unresolved OIDs (missing dependency MIBs?): %v", unresolved)
	}

	oid, err := reg.ParseOID("exampleSensorTemperature.3")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(oid)             // 1.3.6.1.4.1.99999.1.5.1.3.3
	fmt.Println(reg.Format(oid)) // exampleSensorTemperature.3
}
```

(This uses the example module in `mib/testdata/EXAMPLE-MIB.mib` in
the repository.)

- `mib.ParseFile(path)` and `mib.Parse(src string)` return a
  `*mib.Module`: its name, its imports (symbol → source module),
  and its definitions as `*mib.Object` values with kind, syntax,
  access, status, description, index/augments information and —
  after registry resolution — the resolved OID.
- `mib.NewRegistry(modules...)` resolves every object's OID
  across all loaded modules. `reg.Add(module)` adds more later.
- `reg.OID(name)` returns the resolved OID for a symbol;
  `reg.Lookup(name)` returns the object definition.
- `reg.ParseOID(s)` accepts a numeric OID, a bare name, or
  name + numeric suffix (`"exampleSensorTemperature.3"`); unknown
  names are an error.
- `reg.Format(oid)` renders the longest known name plus remaining
  suffix (`"exampleDeviceName.0"`), or the numeric OID if nothing
  matches. `reg.Name(oid)` returns the two parts separately.
- `reg.Unresolved()` lists symbols whose OID could not be
  resolved — almost always a missing dependency MIB (below).
- `reg.ResolveSyntax(syntax)` follows named types and textual
  conventions to the base SMI type and any enumeration.

## Dependencies and built-in roots

A MIB's `IMPORTS` clause names the modules it depends on. To
resolve OIDs rooted in another module, parse that module too and
pass it to the same registry:

```go
vendor, err := mib.ParseFile("VENDOR-MIB.mib")
if err != nil {
	log.Fatal(err)
}
deps, err := mib.ParseFile("VENDOR-REGISTRATION-MIB.mib")
if err != nil {
	log.Fatal(err)
}
reg := mib.NewRegistry(vendor, deps)
fmt.Println("unresolved:", reg.Unresolved())
```

Common standard roots resolve **without** loading the standard
MIBs. The built-in names are: `iso`, `org`, `dod`, `internet`,
`directory`, `mgmt`, `mib-2`, `transmission`, `experimental`,
`private`, `enterprises`, `security`, `snmpV2`, `snmpDomains`,
`snmpProxys`, `snmpModules`, `system`, `interfaces`, `snmp`,
`snmpTraps`, and the framework module roots `snmpFrameworkMIB`,
`snmpMPDMIB`, `snmpTargetMIB`, `snmpNotificationMIB`,
`snmpUsmMIB`, `snmpVacmMIB`, `snmpCommunityMIB`. Anything below
those roots (for example `ifTable` under `interfaces`) needs the
defining MIB loaded.

Resolution is by symbol name across all loaded modules; imports
are recorded (`Module.Imports`) but do not scope resolution. If
two loaded modules define the same symbol name, the later one
wins — load only the MIBs you need, and check `Unresolved()` after
loading.

If a dependency is missing, parsing still succeeds and the
affected symbols appear in `Unresolved()`; their `Object.OID` is
nil. Nothing is silently assigned a wrong OID — but code
generation from such a module will omit unresolved scalars, so
treat unresolved warnings as errors in your build (see
[code generation](mib-codegen.md)).

## Loading a directory of MIBs

```go
entries, err := os.ReadDir("mibs")
if err != nil {
	log.Fatal(err)
}
var modules []*mib.Module
for _, e := range entries {
	if e.IsDir() || !strings.HasSuffix(e.Name(), ".mib") {
		continue
	}
	mod, err := mib.ParseFile(filepath.Join("mibs", e.Name()))
	if err != nil {
		log.Printf("%s: %v", e.Name(), err)
		continue
	}
	modules = append(modules, mod)
}
reg := mib.NewRegistry(modules...)
if unresolved := reg.Unresolved(); len(unresolved) > 0 {
	log.Printf("unresolved: %v", unresolved)
}
_ = reg
```

Parse once at startup and reuse the registry; name lookup is a
map lookup, and `Format` scans the loaded symbols for the longest
prefix match, which is fine for rendering walk output but not
something to call in a hot loop over millions of varbinds with
hundreds of MIBs loaded. A `Registry` is not safe for concurrent
`Add` while other goroutines resolve names; build it first, then
share it read-only.

## Supported constructs

The parser covers the SMI macros used by typical vendor and
standard MIBs:

| Construct | Support |
|---|---|
| `MODULE-IDENTITY`, `OBJECT-IDENTITY` | parsed, OID resolved |
| `OBJECT-TYPE` (SMIv2 `MAX-ACCESS`, SMIv1 `ACCESS`) | parsed: syntax, access, status, description, `INDEX`, `AUGMENTS` |
| `NOTIFICATION-TYPE` | parsed: OID, `OBJECTS` list |
| SMIv1 `TRAP-TYPE` | parsed; OID derived as enterprise + `.0.` + trap number |
| `TEXTUAL-CONVENTION` and type assignments | parsed; enumerations resolve through them |
| `SEQUENCE` / `SEQUENCE OF` | parsed; defines table entries and columns |
| `OBJECT IDENTIFIER` assignments | parsed, OID resolved |
| `OBJECT-GROUP`, `NOTIFICATION-GROUP`, `MODULE-COMPLIANCE` | parsed as definitions; not used by code generation |
| `IMPORTS` / `EXPORTS` | imports recorded; resolution is by symbol name |
| Enumerations (`INTEGER { up(1), down(2) }`) | parsed, including via textual conventions |
| Constraints (`SIZE (0..64)`, ranges) | **skipped** — not enforced at runtime |
| `DEFVAL` | **not applied** — generated objects start at zero values |
| `UNITS`, `REFERENCE`, `DISPLAY-HINT`, revision clauses | parsed/skipped; description first line is kept |

OID assignments are supported in the common forms
`::= { parent arc }` and named-number paths. Exotic ASN.1 beyond
the SMI macros (for example `CHOICE`) is skipped or rejected
rather than modelled.

## Troubleshooting

- **Parse error with a line number** (`line 42: expected …`): the
  module uses a construct the parser does not handle, or the file
  is malformed. Check that line; vendor MIBs occasionally contain
  non-standard syntax that other tools tolerate.
- **Many unresolved symbols**: a dependency MIB is missing. Read
  the module's `IMPORTS`, find those files, and load them too.
- **A name resolves to the wrong OID**: another loaded module
  defines the same symbol name and was loaded later. Load fewer
  modules, or check `reg.Lookup(name)` to see which definition
  won.
- **`ParseOID` rejects a name**: the defining MIB is not loaded,
  or the suffix is not numeric. Names are case-sensitive.
