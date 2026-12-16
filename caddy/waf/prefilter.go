package waf

import (
	"regexp/syntax"
	"strings"
)

type prefilterLiteral struct {
	text          string
	caseSensitive bool
}

// regexPrefilter is a sound necessary-condition prefilter derived from a
// regex's syntax AST. If mightMatch(s) returns false, the regex is guaranteed
// not to match s. Any non-ASCII byte in s returns true so Unicode case folding
// (such as U+017F / U+212A) is always handled by the full regex engine.
type regexPrefilter struct {
	enabled  bool
	byteMask [2]uint64 // covers ASCII bytes 0..127
	literals []prefilterLiteral
}

type prefilterClause struct {
	isByte        bool
	b             byte
	caseSensitive bool
	lit           string
}

func buildRegexPrefilter(pattern string) regexPrefilter {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return regexPrefilter{}
	}
	re = re.Simplify()
	clauses, ok := extractPrefilterClauses(re)
	if !ok || len(clauses) == 0 || len(clauses) > 16 {
		return regexPrefilter{}
	}
	var pf regexPrefilter
	pf.enabled = true
	seenLit := make(map[prefilterLiteral]struct{}, len(clauses))
	for _, c := range clauses {
		if c.isByte {
			pf.setByte(c.b)
			if !c.caseSensitive {
				if c.b >= 'a' && c.b <= 'z' {
					pf.setByte(c.b - ('a' - 'A'))
				} else if c.b >= 'A' && c.b <= 'Z' {
					pf.setByte(c.b + ('a' - 'A'))
				}
			}
		} else {
			lit := prefilterLiteral{text: c.lit, caseSensitive: c.caseSensitive}
			if !lit.caseSensitive {
				lit.text = strings.ToLower(lit.text)
			}
			if _, dup := seenLit[lit]; !dup {
				seenLit[lit] = struct{}{}
				pf.literals = append(pf.literals, lit)
			}
		}
	}
	return pf
}

func (pf *regexPrefilter) setByte(b byte) {
	if b < 128 {
		pf.byteMask[b>>6] |= 1 << (b & 63)
	}
}

func (pf *regexPrefilter) mightMatch(s string) bool {
	if !pf.enabled {
		return true
	}
	m0, m1 := pf.byteMask[0], pf.byteMask[1]
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 128 {
			return true
		}
		if b < 64 {
			if m0&(1<<b) != 0 {
				return true
			}
		} else {
			if m1&(1<<(b-64)) != 0 {
				return true
			}
		}
	}
	for _, lit := range pf.literals {
		if lit.caseSensitive {
			if strings.Contains(s, lit.text) {
				return true
			}
		} else if containsFoldASCIILower(s, lit.text) {
			return true
		}
	}
	return false
}

func extractPrefilterClauses(re *syntax.Regexp) ([]prefilterClause, bool) {
	switch re.Op {
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return extractPrefilterClauses(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return extractPrefilterClauses(re.Sub[0])
		}
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil, false
		}
		for _, r := range re.Rune {
			if r < 0 || r >= 128 {
				return nil, false
			}
		}
		caseSensitive := re.Flags&syntax.FoldCase == 0
		// Prefer a single non-alphanumeric ASCII byte (e.g. '<', ':', '=', '.', '(', '#', '-', '/')
		// because punctuation bytes are checked in O(1) via the bitmask and rarely appear in clean text.
		for _, r := range re.Rune {
			b := byte(r)
			if !isASCIIAlphaNum(b) && b != ' ' && b != '_' {
				return []prefilterClause{{isByte: true, b: b, caseSensitive: caseSensitive}}, true
			}
		}
		if len(re.Rune) >= 2 {
			buf := make([]byte, len(re.Rune))
			for i, r := range re.Rune {
				buf[i] = byte(r)
			}
			return []prefilterClause{{isByte: false, lit: string(buf), caseSensitive: caseSensitive}}, true
		}
		return []prefilterClause{{isByte: true, b: byte(re.Rune[0]), caseSensitive: caseSensitive}}, true
	case syntax.OpConcat:
		var best []prefilterClause
		bestScore := -1
		for _, sub := range re.Sub {
			clauses, ok := extractPrefilterClauses(sub)
			if !ok || len(clauses) == 0 {
				continue
			}
			score := clauseSetScore(clauses)
			if score > bestScore {
				bestScore = score
				best = clauses
			}
		}
		if bestScore >= 0 {
			return best, true
		}
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return nil, false
		}
		var union []prefilterClause
		for _, sub := range re.Sub {
			clauses, ok := extractPrefilterClauses(sub)
			if !ok || len(clauses) == 0 {
				return nil, false
			}
			union = append(union, clauses...)
		}
		return union, true
	}
	return nil, false
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func clauseSetScore(clauses []prefilterClause) int {
	if len(clauses) == 1 {
		c := clauses[0]
		if c.isByte && !isASCIIAlphaNum(c.b) {
			return 100
		}
		if !c.isByte {
			return 50 + min(len(c.lit), 20)
		}
		return 20
	}
	// Multi-clause sets (from nested alternations) are less selective than a single clause.
	punctOnly := true
	for _, c := range clauses {
		if !c.isByte || isASCIIAlphaNum(c.b) {
			punctOnly = false
			break
		}
	}
	if punctOnly {
		return max(1, 40-len(clauses))
	}
	return max(1, 15-len(clauses))
}

func containsFoldASCIILower(s, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}
