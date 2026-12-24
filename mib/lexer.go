package mib

import (
	"fmt"
	"strings"
)

type tokenKind int

const (
	tokIdent tokenKind = iota
	tokNumber
	tokString
	tokSymbol
	tokEOF
)

type token struct {
	kind tokenKind
	text string
	line int
}

func lex(src string) ([]token, error) {
	var toks []token
	line := 1
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '-' && i+1 < len(src) && src[i+1] == '-':
			// Comment to end of line or closing --.
			j := strings.Index(src[i+2:], "--")
			nl := strings.IndexByte(src[i:], '\n')
			if j >= 0 && (nl < 0 || i+2+j < i+nl) {
				i = i + 2 + j + 2
			} else if nl >= 0 {
				i += nl
			} else {
				i = len(src)
			}
		case c == '"':
			j := i + 1
			var sb strings.Builder
			for j < len(src) && src[j] != '"' {
				if src[j] == '\n' {
					line++
				}
				sb.WriteByte(src[j])
				j++
			}
			if j >= len(src) {
				return nil, fmt.Errorf("line %d: unterminated string", line)
			}
			toks = append(toks, token{tokString, sb.String(), line})
			i = j + 1
		case isIdentStart(c):
			j := i
			for j < len(src) && isIdentChar(src[j]) {
				j++
			}
			// A trailing hyphen belongs to the next token (comment).
			text := strings.TrimRight(src[i:j], "-")
			toks = append(toks, token{tokIdent, text, line})
			i += len(text)
		case isDigit(c) || (c == '-' && i+1 < len(src) && isDigit(src[i+1])):
			j := i
			if src[j] == '-' {
				j++
			}
			for j < len(src) && isDigit(src[j]) {
				j++
			}
			toks = append(toks, token{tokNumber, src[i:j], line})
			i = j
		case strings.HasPrefix(src[i:], "::="):
			toks = append(toks, token{tokSymbol, "::=", line})
			i += 3
		case strings.HasPrefix(src[i:], ".."):
			toks = append(toks, token{tokSymbol, "..", line})
			i += 2
		case strings.ContainsRune("{}(),;|", rune(c)):
			toks = append(toks, token{tokSymbol, string(c), line})
			i++
		default:
			// Skip anything else (e.g. stray punctuation in text).
			i++
		}
	}
	toks = append(toks, token{tokEOF, "", line})
	return toks, nil
}

func isIdentStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isIdentChar(c byte) bool {
	return isIdentStart(c) || isDigit(c) || c == '-' || c == '_'
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
