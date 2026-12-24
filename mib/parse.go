package mib

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type parser struct {
	toks []token
	pos  int
}

func (p *parser) peek() token { return p.toks[p.pos] }
func (p *parser) next() token { t := p.toks[p.pos]; p.pos++; return t }
func (p *parser) atEOF() bool { return p.peek().kind == tokEOF }
func (p *parser) is(s string) bool {
	return p.peek().text == s && p.peek().kind != tokEOF
}
func (p *parser) accept(s string) bool {
	if p.is(s) {
		p.pos++
		return true
	}
	return false
}
func (p *parser) expect(s string) error {
	if !p.accept(s) {
		return fmt.Errorf("line %d: expected %q, got %q", p.peek().line, s, p.peek().text)
	}
	return nil
}

// ParseFile parses one MIB file.
func ParseFile(path string) (*Module, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(string(data))
}

// Parse parses SMIv1/SMIv2 MIB module text.
func Parse(src string) (*Module, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	mod := &Module{Imports: make(map[string]string)}

	// Module header: NAME DEFINITIONS ::= BEGIN
	if p.peek().kind != tokIdent {
		return nil, fmt.Errorf("line %d: expected module name", p.peek().line)
	}
	mod.Name = p.next().text
	if err := p.expect("DEFINITIONS"); err != nil {
		return nil, err
	}
	// Optional EXPLICIT/IMPLICIT TAGS, EXTENSIBILITY IMPLIED.
	for !p.is("::=") && !p.atEOF() {
		p.next()
	}
	if err := p.expect("::="); err != nil {
		return nil, err
	}
	if err := p.expect("BEGIN"); err != nil {
		return nil, err
	}

	for !p.atEOF() && !p.is("END") {
		if err := p.parseDefinition(mod); err != nil {
			return nil, err
		}
	}
	return mod, nil
}

func (p *parser) parseDefinition(mod *Module) error {
	if p.accept("IMPORTS") {
		return p.parseImports(mod)
	}
	if p.accept("EXPORTS") {
		for !p.accept(";") && !p.atEOF() {
			p.next()
		}
		return nil
	}
	if p.peek().kind != tokIdent {
		// Skip stray tokens to stay robust on odd modules.
		p.next()
		return nil
	}
	name := p.next().text

	switch {
	case p.is("OBJECT-TYPE"):
		p.next()
		return p.parseObjectType(mod, name)
	case p.is("OBJECT-IDENTITY"):
		p.next()
		return p.parseIdentity(mod, name, KindIdentity)
	case p.is("MODULE-IDENTITY"):
		p.next()
		return p.parseIdentity(mod, name, KindModuleID)
	case p.is("NOTIFICATION-TYPE"):
		p.next()
		return p.parseNotification(mod, name)
	case p.is("TRAP-TYPE"):
		p.next()
		return p.parseTrap(mod, name)
	case p.is("OBJECT-GROUP"):
		p.next()
		return p.parseGroup(mod, name, KindGroup)
	case p.is("NOTIFICATION-GROUP"):
		p.next()
		return p.parseGroup(mod, name, KindGroup)
	case p.is("MODULE-COMPLIANCE"):
		p.next()
		return p.parseGroup(mod, name, KindCompliance)
	case p.is("OBJECT") && p.toks[p.pos+1].text == "IDENTIFIER":
		p.next()
		p.next()
		obj := &Object{Name: name, Kind: KindOID}
		if err := p.parseAssignment(obj); err != nil {
			return err
		}
		mod.Objects = append(mod.Objects, obj)
		return nil
	case p.is("::="):
		// Type assignment: Name ::= syntax / TEXTUAL-CONVENTION / SEQUENCE
		p.next()
		return p.parseTypeAssignment(mod, name)
	default:
		// Value assignment (name Type ::= value) or something we do
		// not model: skip to the assignment and its value.
		p.skipAssignment()
		return nil
	}
}

func (p *parser) parseImports(mod *Module) error {
	var symbols []string
	for !p.accept(";") && !p.atEOF() {
		if p.accept("FROM") {
			from := p.next().text
			for _, s := range symbols {
				mod.Imports[s] = from
			}
			symbols = nil
			continue
		}
		t := p.next()
		if t.kind == tokIdent {
			symbols = append(symbols, t.text)
		}
	}
	return nil
}

// parseClauses reads clauses until ::=, dispatching known ones.
func (p *parser) parseClauses(obj *Object) error {
	return p.parseClausesMode(obj, false)
}

// parseClausesUntilDefinition is for TEXTUAL-CONVENTION, which has
// no ::= assignment: clauses end where the next definition begins.
func (p *parser) parseClausesUntilDefinition(obj *Object) error {
	return p.parseClausesMode(obj, true)
}

func (p *parser) atDefinitionStart() bool {
	if p.peek().kind != tokIdent || p.pos+1 >= len(p.toks) {
		return false
	}
	switch p.toks[p.pos+1].text {
	case "OBJECT-TYPE", "OBJECT-IDENTITY", "MODULE-IDENTITY",
		"NOTIFICATION-TYPE", "TRAP-TYPE", "OBJECT-GROUP",
		"NOTIFICATION-GROUP", "MODULE-COMPLIANCE", "::=", "OBJECT":
		return true
	}
	return false
}

func (p *parser) parseClausesMode(obj *Object, untilDefinition bool) error {
	for !p.is("::=") && !p.atEOF() && !p.is("END") {
		if untilDefinition && p.atDefinitionStart() {
			break
		}
		kw := p.next()
		switch kw.text {
		case "SYNTAX":
			syn, err := p.parseSyntax()
			if err != nil {
				return err
			}
			obj.Syntax = syn
		case "MAX-ACCESS", "ACCESS":
			obj.Access = p.next().text
		case "STATUS":
			obj.Status = p.next().text
		case "DESCRIPTION":
			if p.peek().kind == tokString {
				obj.Description = strings.TrimSpace(p.next().text)
			}
		case "INDEX":
			obj.Index = p.parseNameList()
		case "AUGMENTS":
			names := p.parseNameList()
			if len(names) > 0 {
				obj.Augments = names[0]
			}
		case "OBJECTS":
			obj.Objects = p.parseNameList()
		case "ENTERPRISE":
			obj.Enterprise = p.next().text
		case "DEFVAL", "REFERENCE", "UNITS", "DISPLAY-HINT",
			"LAST-UPDATED", "ORGANIZATION", "CONTACT-INFO", "REVISION",
			"MANDATORY-GROUPS", "GROUP", "VARIATION", "WRITE-SYNTAX",
			"MIN-ACCESS", "CREATION-REQUIRES":
			p.skipClauseValue()
		default:
			// Unknown clause keyword: its value may be a string,
			// name or brace list; skip one value if present.
			p.skipClauseValue()
		}
	}
	return nil
}

func (p *parser) parseObjectType(mod *Module, name string) error {
	obj := &Object{Name: name, Kind: KindObjectType}
	if err := p.parseClauses(obj); err != nil {
		return err
	}
	if err := p.parseAssignment(obj); err != nil {
		return err
	}
	mod.Objects = append(mod.Objects, obj)
	return nil
}

func (p *parser) parseIdentity(mod *Module, name string, kind Kind) error {
	obj := &Object{Name: name, Kind: kind}
	if err := p.parseClauses(obj); err != nil {
		return err
	}
	if err := p.parseAssignment(obj); err != nil {
		return err
	}
	mod.Objects = append(mod.Objects, obj)
	return nil
}

func (p *parser) parseNotification(mod *Module, name string) error {
	obj := &Object{Name: name, Kind: KindNotification}
	if err := p.parseClauses(obj); err != nil {
		return err
	}
	if err := p.parseAssignment(obj); err != nil {
		return err
	}
	mod.Objects = append(mod.Objects, obj)
	return nil
}

func (p *parser) parseTrap(mod *Module, name string) error {
	obj := &Object{Name: name, Kind: KindTrap}
	// TRAP-TYPE clauses end at ::= number.
	for !p.is("::=") && !p.atEOF() {
		kw := p.next()
		switch kw.text {
		case "ENTERPRISE":
			obj.Enterprise = p.next().text
		case "VARIABLES":
			obj.Objects = p.parseNameList()
		case "DESCRIPTION":
			if p.peek().kind == tokString {
				obj.Description = strings.TrimSpace(p.next().text)
			}
		default:
			p.skipClauseValue()
		}
	}
	if err := p.expect("::="); err != nil {
		return err
	}
	n, err := strconv.ParseInt(p.next().text, 10, 64)
	if err != nil {
		return fmt.Errorf("line %d: bad trap number", p.peek().line)
	}
	obj.TrapNumber = n
	mod.Objects = append(mod.Objects, obj)
	return nil
}

func (p *parser) parseGroup(mod *Module, name string, kind Kind) error {
	obj := &Object{Name: name, Kind: kind}
	if err := p.parseClauses(obj); err != nil {
		return err
	}
	if err := p.parseAssignment(obj); err != nil {
		return err
	}
	mod.Objects = append(mod.Objects, obj)
	return nil
}

func (p *parser) parseTypeAssignment(mod *Module, name string) error {
	if p.accept("TEXTUAL-CONVENTION") {
		obj := &Object{Name: name, Kind: KindTextual}
		if err := p.parseClausesUntilDefinition(obj); err != nil {
			return err
		}
		// No ::= assignment follows a textual convention.
		mod.Objects = append(mod.Objects, obj)
		return nil
	}
	if p.is("SEQUENCE") && p.toks[p.pos+1].text == "{" {
		p.next()
		obj := &Object{Name: name, Kind: KindSequence}
		fields, err := p.parseSequenceFields()
		if err != nil {
			return err
		}
		obj.Syntax.Fields = fields
		mod.Objects = append(mod.Objects, obj)
		return nil
	}
	syn, err := p.parseSyntax()
	if err != nil {
		return err
	}
	mod.Objects = append(mod.Objects, &Object{Name: name, Kind: KindType, Syntax: syn})
	return nil
}

func (p *parser) parseSequenceFields() ([]Field, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	var fields []Field
	for !p.accept("}") && !p.atEOF() {
		if p.accept(",") {
			continue
		}
		name := p.next().text
		syn, err := p.parseSyntax()
		if err != nil {
			return nil, err
		}
		fields = append(fields, Field{Name: name, Syntax: syn})
		p.accept(",")
	}
	return fields, nil
}

// parseSyntax parses a SYNTAX clause value.
func (p *parser) parseSyntax() (Syntax, error) {
	var syn Syntax
	if p.accept("SEQUENCE") {
		if p.accept("OF") {
			syn.Name = "SEQUENCE OF"
			syn.SequenceOf = p.next().text
			return syn, nil
		}
		if p.is("{") {
			fields, err := p.parseSequenceFields()
			if err != nil {
				return syn, err
			}
			syn.Name = "SEQUENCE"
			syn.Fields = fields
			return syn, nil
		}
		syn.Name = "SEQUENCE"
		return syn, nil
	}
	// Multi-word base types.
	if p.is("OCTET") {
		p.next()
		p.accept("STRING")
		syn.Name = "OCTET STRING"
	} else if p.is("OBJECT") {
		p.next()
		p.accept("IDENTIFIER")
		syn.Name = "OBJECT IDENTIFIER"
	} else if p.is("BIT") {
		p.next()
		p.accept("STRING")
		syn.Name = "BITS"
	} else {
		syn.Name = p.next().text
	}
	// Enumeration / named-number list.
	if p.is("{") {
		syn.Enum = make(map[string]int64)
		p.next()
		for !p.accept("}") && !p.atEOF() {
			if p.accept(",") {
				continue
			}
			label := p.next().text
			if err := p.expect("("); err != nil {
				return syn, err
			}
			n, _ := strconv.ParseInt(p.next().text, 10, 64)
			if err := p.expect(")"); err != nil {
				return syn, err
			}
			syn.Enum[label] = n
			syn.EnumOrd = append(syn.EnumOrd, label)
			p.accept(",")
		}
	}
	// Constraint: (SIZE (...)), (0..255), etc.
	if p.is("(") {
		p.skipBalanced("(", ")")
	}
	return syn, nil
}

func (p *parser) parseNameList() []string {
	var names []string
	if err := p.expect("{"); err != nil {
		return names
	}
	for !p.accept("}") && !p.atEOF() {
		t := p.next()
		if t.kind == tokIdent && t.text != "IMPLIED" {
			names = append(names, t.text)
		}
	}
	return names
}

// parseAssignment parses ::= { parent arc } or ::= { iso org(3) ... }.
func (p *parser) parseAssignment(obj *Object) error {
	if err := p.expect("::="); err != nil {
		return err
	}
	if err := p.expect("{"); err != nil {
		return err
	}
	var arcs []string
	for !p.accept("}") && !p.atEOF() {
		t := p.next()
		switch t.kind {
		case tokIdent:
			arcs = append(arcs, t.text)
			if p.accept("(") {
				n := p.next().text
				p.accept(")")
				arcs = append(arcs, n)
			}
		case tokNumber:
			arcs = append(arcs, t.text)
		}
	}
	if len(arcs) >= 2 {
		obj.Parent = arcs[len(arcs)-2]
		if n, err := strconv.ParseInt(arcs[len(arcs)-1], 10, 64); err == nil {
			obj.Arc = n
			obj.HasArc = true
		} else {
			// { parent childName } with no number: parent is first.
			obj.Parent = arcs[0]
		}
	} else if len(arcs) == 1 {
		obj.Parent = arcs[0]
	}
	// Full path form { iso(1) org(3) dod(6) internet(1) }:
	// record the numeric path directly.
	if len(arcs) >= 4 {
		var oid []uint32
		numeric := true
		for i := 1; i < len(arcs); i += 2 {
			n, err := strconv.ParseUint(arcs[i], 10, 32)
			if err != nil {
				numeric = false
				break
			}
			oid = append(oid, uint32(n))
		}
		if numeric && len(oid)*2 == len(arcs) {
			obj.OID = oid
		}
	}
	return nil
}

func (p *parser) skipBalanced(open, close string) {
	depth := 0
	for !p.atEOF() {
		t := p.next()
		if t.text == open {
			depth++
		} else if t.text == close {
			depth--
			if depth == 0 {
				return
			}
		}
	}
}

// skipClauseValue skips one clause value: string, name, number,
// brace list or parenthesised group.
func (p *parser) skipClauseValue() {
	switch {
	case p.is("{"):
		p.skipBalanced("{", "}")
	case p.is("("):
		p.skipBalanced("(", ")")
	case p.peek().kind == tokString, p.peek().kind == tokNumber:
		p.next()
	case p.peek().kind == tokIdent && !isClauseKeyword(p.peek().text):
		p.next()
	}
}

func isClauseKeyword(s string) bool {
	switch s {
	case "SYNTAX", "MAX-ACCESS", "ACCESS", "STATUS", "DESCRIPTION",
		"INDEX", "AUGMENTS", "OBJECTS", "ENTERPRISE", "VARIABLES",
		"DEFVAL", "REFERENCE", "UNITS", "DISPLAY-HINT", "LAST-UPDATED",
		"ORGANIZATION", "CONTACT-INFO", "REVISION", "MANDATORY-GROUPS",
		"GROUP", "VARIATION", "WRITE-SYNTAX", "MIN-ACCESS",
		"CREATION-REQUIRES", "END":
		return true
	}
	return false
}

// skipAssignment skips a value assignment we do not model.
func (p *parser) skipAssignment() {
	for !p.atEOF() && !p.is("::=") {
		if p.is("{") {
			p.skipBalanced("{", "}")
			continue
		}
		p.next()
	}
	if p.accept("::=") {
		// Value: brace list, string, number or name.
		p.skipClauseValue()
	}
}
