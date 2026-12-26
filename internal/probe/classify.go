package probe

import (
	"crypto/tls"
	"fmt"
	"slices"
)

// Class says how a server uses post-quantum hybrid key exchange.
type Class string

const (
	HybridPreferred    Class = "hybrid-preferred"
	HybridNotPreferred Class = "hybrid-supported-not-preferred"
	HybridOnly         Class = "hybrid-only"
	ClassicalOnly      Class = "classical-only"
	NoTLS13            Class = "no-tls13"
	Inconclusive       Class = "inconclusive"
)

type verdict struct {
	class     Class
	preferred string // only for a conclusive class
	conflict  bool
	reason    string
}

func undecided(format string, args ...any) verdict {
	return verdict{class: Inconclusive, reason: fmt.Sprintf(format, args...)}
}

// disagreement is for two connections that say different things. The server is
// then not classed at all.
func disagreement(format string, args ...any) verdict {
	v := undecided(format, args...)
	v.conflict = true
	return v
}

// classify decides from the observations alone. A conclusive TLS 1.3 class
// needs all three to agree: a proven group, the preference connection and a
// normal handshake. Missing evidence gives inconclusive, never a class.
func classify(groups []GroupResult, preference Preference, confirm Confirm) verdict {
	var proven []GroupResult
	var hybrid, classical, hybridUnknown, classicalUnknown bool
	var firstUnknown GroupResult
	for _, g := range groups {
		switch g.Status {
		case Supported:
			proven = append(proven, g)
			hybrid = hybrid || g.Hybrid
			classical = classical || !g.Hybrid
		case Unknown:
			hybridUnknown = hybridUnknown || g.Hybrid
			classicalUnknown = classicalUnknown || !g.Hybrid
			if firstUnknown.Name == "" {
				firstUnknown = g
			}
		}
	}
	if len(proven) == 0 {
		return classifyUnproven(firstUnknown, preference, confirm)
	}
	provenByName := func(name string) int {
		return slices.IndexFunc(proven, func(g GroupResult) bool { return g.Name == name })
	}

	if !confirm.Completed {
		return disagreement("the probes found %s, but a normal handshake failed: %s", proven[0].Name, confirm.Error)
	}
	if confirm.versionID != tls.VersionTLS13 {
		return disagreement("the probes found %s, but a normal handshake used %s", proven[0].Name, confirm.Version)
	}
	if preference.Group == "" {
		if preference.Refused {
			return disagreement("%s works alone, but the server refused it among all groups", proven[0].Name)
		}
		return undecided("preference unknown: %s", preference.Detail)
	}
	i := provenByName(preference.Group)
	if i < 0 {
		return disagreement("the server prefers %s, which it did not accept alone", preference.Group)
	}
	if confirm.Group != preference.Group {
		return disagreement("the server picked %s for the probe and %s for a normal handshake",
			preference.Group, confirm.Group)
	}

	v := verdict{preferred: preference.Group}
	switch {
	case proven[i].Hybrid && classical:
		v.class = HybridPreferred
	case proven[i].Hybrid && classicalUnknown:
		return undecided("hybrid works, but it is unknown whether classical groups do")
	case proven[i].Hybrid:
		v.class = HybridOnly
	case hybrid:
		v.class = HybridNotPreferred
	case hybridUnknown:
		return undecided("unknown whether a hybrid group works: %s: %s", firstUnknown.Name, firstUnknown.Detail)
	default:
		v.class = ClassicalOnly
	}
	return v
}

// classifyUnproven decides when no group of the scanner was accepted.
func classifyUnproven(firstUnknown GroupResult, preference Preference, confirm Confirm) verdict {
	if firstUnknown.Name != "" {
		return undecided("%s: %s", firstUnknown.Name, firstUnknown.Detail)
	}
	if preference.Group != "" {
		return disagreement("every group was refused alone, but the server picked %s", preference.Group)
	}
	if !preference.Refused {
		return undecided("preference unknown: %s", preference.Detail)
	}
	if !confirm.Completed {
		return undecided("no group was accepted and a normal handshake failed: %s", confirm.Error)
	}
	if confirm.versionID < tls.VersionTLS13 {
		return verdict{class: NoTLS13}
	}
	// secp521r1 is the one group a normal handshake offers and the probes do not.
	if confirm.groupID == tls.CurveP521 {
		return verdict{class: ClassicalOnly, preferred: confirm.Group}
	}
	return disagreement("every group was refused alone, but a normal handshake used %s", confirm.Group)
}
