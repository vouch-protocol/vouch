package rules

import (
	"strconv"
	"strings"
)

// Covers reports whether the file pattern p covers path x: x is p, or sits
// beneath it.
func Covers(p, x string) bool { return covers(p, x) }

func covers(p, x string) bool {
	if p == "/" || p == x {
		return true
	}
	return strings.HasPrefix(x, p+"/")
}

// Answer is what a rule set says about one file path: the operations every
// covering rule allows together, and whether any covering rule is single use.
type Answer struct {
	Ops       map[string]bool
	SingleUse bool
	// Grant is the index of the most specific single-use rule that covers the
	// path, or -1. Its one-use grant is the one a use of the path spends.
	Grant int
	// Covered is false when no rule covers the path at all.
	Covered bool
}

// FileAnswer works out the rule set's answer for one file path.
func (s RuleSet) FileAnswer(path string) Answer {
	a := Answer{Ops: map[string]bool{}, Grant: -1}
	best := -1
	for i, r := range s.Rules {
		if r.Kind != KindFile || !covers(r.Path, path) {
			continue
		}
		a.Covered = true
		for _, op := range r.Ops {
			a.Ops[op] = true
		}
		if r.SingleUse {
			a.SingleUse = true
			if best < 0 || len(r.Path) > len(s.Rules[best].Path) {
				best = i
			}
		}
	}
	a.Grant = best
	return a
}

// CheckNarrower returns nil when child allows nothing that parent does not:
// for every path and operation the child allows, the parent allows it too,
// and wherever the parent is single use the child is single use as well.
// The same holds for every host and port it may connect to and every host
// it may ping. It
// is the non-expansion rule of delegation, checked against the rules the
// kernel will enforce.
//
// Patterns are path prefixes, so checking every pattern that appears in
// either rule set covers every path: any path's answer equals the answer at
// the longest listed pattern above it.
func CheckNarrower(child, parent RuleSet) error {
	if child.Profile != parent.Profile {
		return refuse("the child rule set uses profile %q and the parent %q", child.Profile, parent.Profile)
	}
	var patterns []string
	for _, set := range []RuleSet{child, parent} {
		for _, r := range set.Rules {
			if r.Kind == KindFile {
				patterns = append(patterns, r.Path)
			}
		}
	}
	for _, p := range patterns {
		c, par := child.FileAnswer(p), parent.FileAnswer(p)
		for _, op := range []string{OpRead, OpWrite} {
			if !c.Ops[op] {
				continue
			}
			if !par.Ops[op] {
				return refuse("the child asks for %s on %s, which the parent does not allow", op, p)
			}
			if par.SingleUse && !c.SingleUse {
				return refuse("the parent allows %s on %s once only, and the child asks for it without that limit", op, p)
			}
		}
	}
	for _, r := range child.Rules {
		if r.Kind != KindConnect {
			continue
		}
		var match *Rule
		for i := range parent.Rules {
			pr := &parent.Rules[i]
			if pr.Kind == KindConnect && pr.Host == r.Host && pr.Port == r.Port {
				match = pr
				break
			}
		}
		if match == nil {
			return refuse("the child asks to connect to %s, which the parent does not allow", hostPort(r.Host, r.Port))
		}
		if match.SingleUse && !r.SingleUse {
			return refuse("the parent allows connecting to %s once only, and the child asks for it without that limit", hostPort(r.Host, r.Port))
		}
	}
	for _, r := range child.Rules {
		if r.Kind != KindICMP {
			continue
		}
		found := false
		for _, pr := range parent.Rules {
			if pr.Kind == KindICMP && pr.Host == r.Host {
				found = true
				break
			}
		}
		if !found {
			return refuse("the child asks to ping %s, which the parent does not allow", r.Host)
		}
	}
	return nil
}

func hostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}
