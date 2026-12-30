// The general library-call rule: a call into a crypto namespace that no binding
// describes, whose own words say it does a cryptographic operation and which
// states the algorithm as a whole name.

package scan

import (
	"fmt"
	"slices"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

const libraryCallRule = "library-call.generic"

// operationWords are the words of a callee name that say the call does
// something with an algorithm, with the role each states ("" states none).
var operationWords = map[string]string{
	"sign": "sign", "signer": "sign", "signing": "sign", "signature": "sign",
	"verify": "verify", "verifier": "verify", "verification": "verify",
	"encrypt": "encrypt", "encrypter": "encrypt", "encryptor": "encrypt", "encryption": "encrypt",
	"decrypt": "decrypt", "decrypter": "decrypt", "decryptor": "decrypt", "decryption": "decrypt",
	"seal": "encrypt", "sealer": "encrypt",
	"hash": "hash", "hasher": "hash", "hashing": "hash", "digest": "hash", "hexdigest": "hash",
	"derive": "kdf", "deriver": "kdf", "derivation": "kdf",
	"generate": "", "generator": "", "generation": "",
	"new": "", "create": "", "init": "", "initialize": "", "builder": "",
}

// notAlgorithms are the entity types a call cannot be said to run.
var notAlgorithms = []string{"library", "mode", "padding", "protocol", "rng", "curve"}

// calleeSegments splits a symbol at its namespace and member separators,
// without call parentheses and type arguments.
func calleeSegments(symbol string) []string {
	symbol = strings.ReplaceAll(knowledge.StripTypeArgs(symbol), "()", "")
	return strings.FieldsFunc(symbol, func(r rune) bool {
		return r == '.' || r == '/' || r == ':' || r == '\\'
	})
}

// accessorWords begin the name of a method that reads or sets something: it
// may name an algorithm, but it does not run one.
var accessorWords = []string{"get", "set", "is", "has", "register", "unregister"}

// operationRole reports whether the callee name holds an operation word, and
// the role it states. A more specific word wins over "new" or "builder".
func operationRole(name string) (role string, ok bool) {
	for _, w := range nameWords(name) {
		if r, is := operationWords[w]; is {
			ok = true
			if r != "" {
				role = r
			}
		}
	}
	return role, ok
}

func (fc *fileCtx) algorithmNamed(name string) (knowledge.Entity, bool) {
	e, ok := fc.e.ix.kb.Resolve(name)
	if !ok || slices.Contains(notAlgorithms, e.Type) {
		return knowledge.Entity{}, false
	}
	return e, true
}

// statedByName reports whether the namespace of a symbol is written so that it
// cannot be a local variable that merely has the same name: it has more than
// one segment or is followed by a path separator, or the file imports it.
func (fc *fileCtx) statedByName(symbol, prefix string) bool {
	if len(calleeSegments(prefix)) > 1 || strings.HasPrefix(strings.TrimPrefix(symbol, prefix), "::") {
		return true
	}
	for _, imp := range fc.imports {
		if knowledge.UnderNamespace(strings.ToLower(imp.Symbol), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}

// argumentNames returns the whole names one argument states: a literal or a
// folded constant, or the last part of a constant written under a crypto
// namespace of the language (crypto.SHA256).
func (fc *fileCtx) argumentNames(a observe.Arg) []string {
	switch {
	case a.Kind == observe.ArgLiteral && a.LitType == observe.LitString:
		return []string{a.Value}
	case a.Resolved != "":
		return []string{a.Resolved}
	case a.Kind != observe.ArgIdentifier:
		return nil
	}
	forms := fc.qualified(a.Value)
	if strings.Contains(a.Value, "::") {
		forms = append(forms, a.Value)
	}
	for _, form := range forms {
		for _, ns := range fc.e.ix.namespaces[fc.lang] {
			if knowledge.UnderNamespace(form, ns) {
				segs := calleeSegments(form)
				return segs[len(segs)-1:]
			}
		}
	}
	return nil
}

// libraryCall applies the general rule to a call no binding matched.
func (fc *fileCtx) libraryCall(o observe.Observation) *outcome {
	none := &outcome{}
	if o.Kind != observe.KindCall || o.Via != "" {
		return none
	}
	prefix, ok := fc.e.ix.unmodeled(o.Lang, o.Symbol, fc.imports)
	if !ok || !fc.statedByName(o.Symbol, prefix) {
		return none
	}
	segs := calleeSegments(o.Symbol)
	if len(segs) == 0 {
		return none
	}
	last := segs[len(segs)-1]
	words := nameWords(last)
	if len(words) > 1 && (slices.Contains(accessorWords, words[0]) || words[len(words)-1] == "func" || words[len(words)-1] == "function") {
		return none
	}
	role, op := operationRole(last)
	if _, named := fc.algorithmNamed(last); !op && !named {
		return none
	}
	var found []knowledge.Entity
	add := func(name string) {
		if e, ok := fc.algorithmNamed(name); ok && !slices.ContainsFunc(found, func(x knowledge.Entity) bool { return x.ID == e.ID }) {
			found = append(found, e)
		}
	}
	for _, s := range segs {
		add(s)
	}
	where := "the call name"
	if len(found) == 0 {
		where = "an argument"
		for _, a := range o.Args {
			for _, name := range fc.argumentNames(a) {
				add(name)
			}
		}
	}
	// A family named beside one of its members adds nothing.
	ancestors := map[string]bool{}
	for _, e := range found {
		for _, id := range fc.e.ix.kb.Ancestors(e.ID) {
			ancestors[id] = true
		}
	}
	found = slices.DeleteFunc(found, func(e knowledge.Entity) bool { return ancestors[e.ID] })
	if len(found) == 0 {
		return none
	}
	out := &outcome{
		matched: true, status: finding.StatusResolved, rule: libraryCallRule, conf: "medium", evidence: evidenceOf(o),
		role:   roleOfType(found[0].Type, role),
		detail: fmt.Sprintf("no rule describes this call into %s; the algorithm is read from %s", prefix, where),
	}
	if out.role == "" {
		out.role = "unknown"
	}
	if len(found) == 1 {
		out.comps = fc.e.ix.expand(found[0], out.role)
		return out
	}
	out.status, out.conf = finding.StatusAmbiguous, "low"
	for _, e := range found {
		out.cands = append(out.cands, primaryComp(fc.e.ix.expand(e, out.role)))
	}
	return out
}

// dropRepeatedLibraryCalls removes a general-rule finding when a binding
// already reports the same algorithm on the same line, and all but the first
// general-rule finding of one algorithm on a line.
func dropRepeatedLibraryCalls(fs []finding.Finding) []finding.Finding {
	type at struct {
		line int
		alg  string
	}
	names := func(f finding.Finding) []string {
		out := []string{f.Algorithm}
		for _, c := range f.Candidates {
			out = append(out, c.Algorithm)
		}
		return out
	}
	bound := map[at]bool{}
	for _, f := range fs {
		if f.Rule != libraryCallRule {
			for _, n := range names(f) {
				bound[at{f.Line, n}] = true
			}
		}
	}
	out := fs[:0]
	for _, f := range fs {
		if f.Rule == libraryCallRule {
			repeated := false
			for _, n := range names(f) {
				if n != "" && bound[at{f.Line, n}] {
					repeated = true
				}
			}
			if repeated {
				continue
			}
			for _, n := range names(f) {
				if n != "" {
					bound[at{f.Line, n}] = true
				}
			}
		}
		out = append(out, f)
	}
	return out
}
