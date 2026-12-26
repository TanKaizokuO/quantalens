package diff

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"quantalens/internal/probe"
)

// Severity says how much a finding matters to the gate.
type Severity string

const (
	Regression Severity = "regression"
	Change     Severity = "change"
	Note       Severity = "note"
)

// Rules that make a finding.
const (
	HybridLost            = "hybrid-lost"
	HybridNotPreferred    = "hybrid-not-preferred"
	TLS13Lost             = "tls13-lost"
	BecameInconclusive    = "became-inconclusive"
	NewWithoutHybrid      = "new-without-hybrid"
	NoHybridAfterUnknown  = "no-hybrid-after-inconclusive"
	PostQuantumNameLost   = "pq-name-lost"
	EndpointRemoved       = "endpoint-removed"
	NoEndpointsLeft       = "no-endpoints-left"
	EndpointAdded         = "endpoint-added"
	StillInconclusive     = "still-inconclusive"
	ClassChanged          = "class-changed"
	PreferredGroupChanged = "preferred-group-changed"
	AlgorithmAdded        = "algorithm-added"
	AlgorithmRemoved      = "algorithm-removed"
)

// Finding is one difference.
type Finding struct {
	Severity Severity `json:"severity"`
	Rule     string   `json:"rule"`
	Endpoint string   `json:"endpoint,omitempty"` // its bom-ref
	Message  string   `json:"message"`
}

// Report is the outcome of a comparison.
type Report struct {
	Findings []Finding
	// Weaker is set when assets had to be compared by name only.
	Weaker string
}

// FailOn says which findings fail the gate.
type FailOn string

const (
	FailOnRegression FailOn = "regression"
	FailOnAny        FailOn = "any"
	FailOnNone       FailOn = "none"
)

// Fails says whether the gate fails. With "any" every difference counts, a
// removed endpoint too. An endpoint that stays inconclusive is no difference.
func (r Report) Fails(on FailOn) bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool {
		switch on {
		case FailOnNone:
			return false
		case FailOnAny:
			return f.Rule != StillInconclusive
		}
		return f.Severity == Regression
	})
}

func (r *Report) add(severity Severity, rule, ref, format string, args ...any) {
	r.Findings = append(r.Findings, Finding{severity, rule, ref, fmt.Sprintf(format, args...)})
}

// Compare says what differs between an older and a newer inventory.
func Compare(older, newer Inventory) Report {
	var report Report
	removed := 0
	for _, ref := range slices.Sorted(maps.Keys(older.endpoints)) {
		before := older.endpoints[ref]
		after, ok := newer.endpoints[ref]
		switch {
		case ok:
			report.endpoint(ref, before, after)
		case newer.refs[ref]:
			report.add(Regression, BecameInconclusive, ref,
				"was %s, and the new file has this bom-ref without a quantalens class", before.class)
		default:
			removed++
			report.add(Note, EndpointRemoved, ref, "not in the new file, it was %s", before.class)
		}
	}
	// One endpoint that is gone may be on purpose. All of them gone, with none
	// in their place, is what a broken scan looks like.
	if removed > 0 && len(newer.endpoints) == 0 {
		report.add(Regression, NoEndpointsLeft, "",
			"the old file has %d endpoint(s) and the new file has none, so nothing was verified", len(older.endpoints))
	}
	for _, ref := range slices.Sorted(maps.Keys(newer.endpoints)) {
		if _, ok := older.endpoints[ref]; ok {
			continue
		}
		if after := newer.endpoints[ref]; hybridClass(after.class) {
			report.add(Change, EndpointAdded, ref, "new endpoint, %s", after.class)
		} else {
			report.add(Regression, NewWithoutHybrid, ref, "new endpoint without proven hybrid: %s", describe(after))
		}
	}
	if older.weak() || newer.weak() {
		report.byName(older, newer)
	}
	rank := map[Severity]int{Regression: 0, Change: 1, Note: 2}
	slices.SortStableFunc(report.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(rank[a.Severity], rank[b.Severity]), cmp.Compare(a.Endpoint, b.Endpoint))
	})
	return report
}

func hybridClass(c probe.Class) bool {
	return c == probe.HybridPreferred || c == probe.HybridNotPreferred || c == probe.HybridOnly
}

// hybrid says whether the inventory holds proof of a hybrid group.
func (e endpoint) hybrid() bool {
	return hybridClass(e.class) || e.class == probe.Inconclusive && e.postQuantum()
}

func describe(e endpoint) string {
	if e.class == probe.Inconclusive && e.reason != "" {
		return fmt.Sprintf("%s (%s)", e.class, e.reason)
	}
	return string(e.class)
}

// endpoint compares one endpoint that both files have.
func (r *Report) endpoint(ref string, before, after endpoint) {
	found := len(r.Findings)
	unknownBefore := before.class == probe.Inconclusive
	switch {
	// Nothing is claimed about hybrid here: an inconclusive scan does not know.
	case after.class == probe.Inconclusive && !unknownBefore:
		r.add(Regression, BecameInconclusive, ref, "was %s, now %s", before.class, describe(after))
	case before.hybrid() && !after.hybrid():
		r.add(Regression, HybridLost, ref, "hybrid key exchange is no longer proven: was %s, now %s",
			before.class, describe(after))
	// A first answer without hybrid counts like a new endpoint without it.
	case unknownBefore && (after.class == probe.ClassicalOnly || after.class == probe.NoTLS13):
		r.add(Regression, NoHybridAfterUnknown, ref, "was inconclusive, now %s", after.class)
	case unknownBefore && after.class == probe.Inconclusive:
		r.add(Note, StillInconclusive, ref, "inconclusive in both files, so it is not verified")
	}
	preferred := before.class == probe.HybridPreferred || before.class == probe.HybridOnly
	if preferred && after.class == probe.HybridNotPreferred {
		r.add(Regression, HybridNotPreferred, ref, "hybrid is no longer preferred: was %s, now %s with %s preferred",
			before.class, after.class, after.preferred)
	}
	spoke13 := before.class == probe.ClassicalOnly || hybridClass(before.class)
	if spoke13 && after.class == probe.NoTLS13 {
		r.add(Regression, TLS13Lost, ref, "TLS 1.3 is gone: was %s", before.class)
	}
	regressed := slices.ContainsFunc(r.Findings[found:], func(f Finding) bool { return f.Severity == Regression })
	if !regressed && before.class != after.class {
		r.add(Change, ClassChanged, ref, "was %s, now %s", before.class, after.class)
	}
	if before.preferred != "" && after.preferred != "" && before.preferred != after.preferred {
		r.add(Change, PreferredGroupChanged, ref, "preferred group was %s, now %s", before.preferred, after.preferred)
	}
	for _, name := range onlyIn(after.algorithms, before.algorithms) {
		r.add(Change, AlgorithmAdded, ref, "%s is now listed", after.algorithms[name])
	}
	for _, name := range onlyIn(before.algorithms, after.algorithms) {
		r.add(Change, AlgorithmRemoved, ref, "%s is no longer listed", before.algorithms[name])
	}
}

// onlyIn returns the keys of a that b does not have, sorted.
func onlyIn(a, b map[string]string) []string {
	var keys []string
	for _, key := range slices.Sorted(maps.Keys(a)) {
		if _, ok := b[key]; !ok {
			keys = append(keys, key)
		}
	}
	return keys
}

func (inventory Inventory) weak() bool {
	return inventory.unattached > 0 || len(inventory.endpoints) == 0
}

// byName compares the algorithm names of the two files as a whole. It is all
// that can be said about assets without an endpoint.
func (r *Report) byName(older, newer Inventory) {
	r.Weaker = fmt.Sprintf("weaker comparison: assets without a quantalens endpoint (old file %d, new file %d) "+
		"are compared by algorithm name only. A loss on one server is not seen while another still lists the name.",
		older.unattached, newer.unattached)
	for _, name := range onlyIn(older.algorithms, newer.algorithms) {
		if isPostQuantumKEM(name) {
			r.add(Regression, PostQuantumNameLost, "", "post-quantum key exchange %s is in no asset of the new file",
				older.algorithms[name])
		} else {
			r.add(Change, AlgorithmRemoved, "", "%s is in no asset of the new file", older.algorithms[name])
		}
	}
	for _, name := range onlyIn(newer.algorithms, older.algorithms) {
		r.add(Change, AlgorithmAdded, "", "%s is new in the inventory", newer.algorithms[name])
	}
}
