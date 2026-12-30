// Receiver and constructor tracking: which type a variable holds, so a method call on it finds its binding.

package scan

import (
	"sort"
	"strings"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
)

func typeScope(o observe.Observation) string {
	fn := o.Function
	if strings.HasPrefix(o.Symbol, "self.") || strings.HasPrefix(o.Symbol, "cls.") {
		fn = ""
	}
	return o.Class + "\x00" + fn + "\x00" + o.Symbol
}

// collectTypes follows direct constructor assignments. An intervening or
// competing assignment makes the receiver unresolved rather than guessed.
func (fc *fileCtx) collectTypes() {
	type ctorCall struct {
		obs observe.Observation
		typ string
		at  int // position in fc.obs
	}
	calls := map[int][]ctorCall{}
	for i, o := range fc.obs {
		if o.Kind != observe.KindCall {
			continue
		}
		if t := fc.constructorType(o); t != "" {
			calls[o.Line] = append(calls[o.Line], ctorCall{obs: o, typ: t, at: i})
		}
	}
	for line := range calls {
		cs := calls[line]
		sort.Slice(cs, func(i, j int) bool { return cs[i].obs.Col < cs[j].obs.Col })
	}
	for _, o := range fc.obs {
		if o.Kind != observe.KindAssignment && o.Kind != observe.KindConstant {
			continue
		}
		var typ string
		created := 0
		cs := calls[o.Line]
		if len(cs) > 0 {
			start := sort.Search(len(cs), func(i int) bool { return cs[i].obs.Col >= o.Col })
			maxCol := o.Col + len(o.Raw) + 32
			for j := start; j < len(cs); j++ {
				c := cs[j].obs
				if c.Col > maxCol {
					break
				}
				if c.File == o.File && strings.Contains(o.Raw, c.Raw) {
					typ, created = cs[j].typ, cs[j].at
					break
				}
			}
		}
		fc.typeFacts[typeScope(o)] = append(fc.typeFacts[typeScope(o)], typeFact{typ, o.Line, created})
	}
}

func (fc *fileCtx) receiverBinding(o observe.Observation) ([]knowledge.Binding, bool) {
	i := strings.LastIndexByte(o.Symbol, '.')
	if i < 1 {
		return nil, false
	}
	recv, method := o.Symbol[:i], o.Symbol[i+1:]
	if strings.HasSuffix(recv, "()") {
		var typ string
		ctorSymbol := strings.TrimSuffix(recv, "()")
		for _, candidate := range fc.obs {
			if candidate.Kind == observe.KindCall && candidate.File == o.File && candidate.Line == o.Line && candidate.Symbol == ctorSymbol {
				typ = fc.constructorType(candidate)
				break
			}
		}
		if typ != "" {
			bs := fc.e.ix.candidates(o.Lang, typ+"."+method, fc.wild)
			var typed []knowledge.Binding
			for _, b := range bs {
				if b.ReceiverType == typ {
					typed = append(typed, b)
				}
			}
			return typed, false
		}
	}
	keys := []string{o.Class + "\x00" + o.Function + "\x00" + recv, o.Class + "\x00\x00" + recv, "\x00\x00" + recv}
	var facts []string
	for _, key := range keys {
		if fs := fc.typeFacts[key]; len(fs) > 0 {
			for _, fact := range fs {
				if fact.line <= o.Line {
					facts = append(facts, fact.typ)
				}
			}
			if len(facts) == 0 {
				continue
			}
			break
		}
	}
	if len(facts) == 0 {
		return nil, false
	}
	typ := facts[0]
	for _, t := range facts {
		if t != typ || t == "" {
			for _, known := range facts {
				if known != "" && len(fc.e.ix.candidates(o.Lang, known+"."+method, fc.wild)) > 0 {
					return nil, true
				}
			}
			return nil, false
		}
	}
	bs := fc.e.ix.candidates(o.Lang, typ+"."+method, fc.wild)
	var typed []knowledge.Binding
	for _, b := range bs {
		if b.ReceiverType == typ {
			typed = append(typed, b)
		}
	}
	return typed, false
}

// constructorType checks a binding's argument guard before trusting its
// declared return type. Several constructors can share a symbol but return
// different service types according to a literal argument.
func (fc *fileCtx) constructorType(o observe.Observation) string {
	var typ string
	for _, b := range fc.e.ix.constructors[bindingKey(o.Lang, o.Symbol)] {
		matched := true
		if b.AnyArgEquals != "" || b.AnyArgPrefix != "" || b.AnyArgName != "" {
			matched = false
			for _, arg := range o.Args {
				if b.AnyArgName != "" && arg.Name == b.AnyArgName || arg.Kind != observe.ArgUnknown && (b.AnyArgEquals != "" && arg.Value == b.AnyArgEquals || b.AnyArgPrefix != "" && strings.HasPrefix(arg.Value, b.AnyArgPrefix)) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		if typ != "" && typ != b.ConstructorType {
			return ""
		}
		typ = b.ConstructorType
	}
	return typ
}

// isProperty reports a setting of a member of a variable (aes.Mode = x) in
// source code. Configuration files have keys, not variables.
func isProperty(o observe.Observation) bool {
	return (o.Kind == observe.KindConfigKey || o.Kind == observe.KindAssignment) &&
		o.Lang != "config" && strings.LastIndexByte(o.Symbol, '.') > 0
}

// propertyBinding is the params-only binding of a property of a typed
// receiver. A receiver of conflicting types matches nothing.
func (fc *fileCtx) propertyBinding(o observe.Observation) []knowledge.Binding {
	bs, conflict := fc.receiverBinding(o)
	if conflict {
		return nil
	}
	var out []knowledge.Binding
	for _, b := range bs {
		if b.ParamsOnly {
			out = append(out, b)
		}
	}
	return out
}

// creation is the call that made the object a property is set on: the latest
// constructor assigned to the variable, earlier in the same function.
func (fc *fileCtx) creation(o observe.Observation) (int, bool) {
	dot := strings.LastIndexByte(o.Symbol, '.')
	latest := typeFact{}
	for _, fact := range fc.typeFacts[o.Class+"\x00"+o.Function+"\x00"+o.Symbol[:dot]] {
		if fact.line <= o.Line && fact.line >= latest.line {
			latest = fact
		}
	}
	return latest.call, latest.typ != ""
}
