package manifest

import (
	"regexp"
	"strings"

	"encrypinv/internal/core/lang"
)

// Build files are programs. Only quoted literals are read; nothing is run and
// no variable or catalog accessor (libs.x, project(...)) is followed.
var (
	// "group:name", "group:name:version" and longer forms.
	coordinate = regexp.MustCompile(`["']([A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*)(?::([^"':\s@]*))?(?::[A-Za-z0-9_.-]+)?(?:@[A-Za-z]+)?["']`)
	// group: "g", name: "a" (Groovy) and group = "g", name = "a" (Kotlin).
	mapCoordinate = regexp.MustCompile(`\bgroup\s*[:=]\s*["']([A-Za-z0-9_.-]+)["']\s*,\s*name\s*[:=]\s*["']([A-Za-z0-9_.-]+)["'](?:\s*,\s*version\s*[:=]\s*["']([^"']*)["'])?`)
	gemCall       = regexp.MustCompile(`(?:^\s*gem\b|\.add(?:_runtime|_development)?_dependency\b)\s*\(?\s*["']([A-Za-z0-9_][A-Za-z0-9_.-]*)["'](?:\s*,\s*["']([^"']*)["'])?`)
)

// withoutComments blanks comments and keeps every byte offset. Quoted text is
// left alone, so a comment marker inside it does not count.
func withoutComments(src []byte, hash bool) []byte {
	out := append([]byte(nil), src...)
	blank := func(i, j int) {
		for ; i < j && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	find := func(from int, end string) int {
		if k := strings.Index(string(src[from:]), end); k >= 0 {
			return from + k + len(end)
		}
		return len(src)
	}
	for i := 0; i < len(src); i++ {
		ch := src[i]
		lineStart := i == 0 || src[i-1] == '\n'
		switch {
		case ch == '"' || ch == '\'':
			for i++; i < len(src) && src[i] != ch && src[i] != '\n'; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case hash && lineStart && strings.HasPrefix(string(src[i:min(i+6, len(src))]), "=begin"):
			j := find(i, "\n=end")
			blank(i, j)
			i = j - 1
		case hash && ch == '#' || !hash && ch == '/' && i+1 < len(src) && src[i+1] == '/':
			j := i
			for j < len(src) && src[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j - 1
		case !hash && ch == '/' && i+1 < len(src) && src[i+1] == '*':
			j := find(i+2, "*/")
			blank(i, j)
			i = j - 1
		}
	}
	return out
}

func readLiteralCalls(c *collector, m lang.Manifest) {
	gems := m.Ecosystem == lang.EcosystemRubyGems
	offset := 0
	for _, line := range strings.SplitAfter(string(withoutComments(c.file.Content, gems)), "\n") {
		if gems {
			for _, x := range gemCall.FindAllStringSubmatchIndex(line, -1) {
				c.at(offset+x[2], line[x[2]:x[3]], group(line, x, 2))
			}
		} else if !strings.Contains(line, "exclude") {
			for _, x := range coordinate.FindAllStringSubmatchIndex(line, -1) {
				c.at(offset+x[2], line[x[2]:x[3]], group(line, x, 2))
			}
			for _, x := range mapCoordinate.FindAllStringSubmatchIndex(line, -1) {
				c.at(offset+x[2], line[x[2]:x[3]]+":"+line[x[4]:x[5]], group(line, x, 3))
			}
		}
		offset += len(line)
	}
}

// group is submatch n of an index match, or "".
func group(s string, x []int, n int) string {
	if x[2*n] < 0 {
		return ""
	}
	return s[x[2*n]:x[2*n+1]]
}
