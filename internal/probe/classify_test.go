package probe

import (
	"crypto/tls"
	"testing"

	"quantalens/internal/wire"
)

// observed builds group results: every group is refused unless named.
func observed(statuses map[string]Status) []GroupResult {
	var results []GroupResult
	for _, g := range wire.Groups() {
		status := Refused
		if s, ok := statuses[g.Name]; ok {
			status = s
		}
		results = append(results, GroupResult{Name: g.Name, ID: g.ID, Hybrid: g.Hybrid, Status: status})
	}
	return results
}

func completed(version uint16, group tls.CurveID) Confirm {
	return Confirm{Completed: true, Version: tls.VersionName(version), Group: groupName(group), versionID: version, groupID: group}
}

// The rules on their own, also for observations that no lab server produces.
func TestClassifyRules(t *testing.T) {
	const hybridName, classicalName = "X25519MLKEM768", "X25519"
	both := map[string]Status{hybridName: Supported, classicalName: Supported}
	prefersHybrid := Preference{Group: hybridName}
	prefersClassical := Preference{Group: classicalName}
	refused := Preference{Refused: true}
	usedHybrid := completed(tls.VersionTLS13, tls.X25519MLKEM768)
	usedClassical := completed(tls.VersionTLS13, tls.X25519)
	failed := Confirm{Error: "timeout"}

	tests := []struct {
		name       string
		statuses   map[string]Status
		preference Preference
		confirm    Confirm
		class      Class
		conflict   bool
	}{
		{"hybrid preferred", both, prefersHybrid, usedHybrid, HybridPreferred, false},
		{"classical preferred", both, prefersClassical, usedClassical, HybridNotPreferred, false},
		{"hybrid only", map[string]Status{hybridName: Supported}, prefersHybrid, usedHybrid, HybridOnly, false},
		{"classical only", map[string]Status{classicalName: Supported}, prefersClassical, usedClassical, ClassicalOnly, false},
		{"no TLS 1.3", nil, refused, completed(tls.VersionTLS12, tls.X25519), NoTLS13, false},
		{"only secp521r1", nil, refused, completed(tls.VersionTLS13, tls.CurveP521), ClassicalOnly, false},

		// Missing evidence never ends in a class.
		{"one hybrid timed out", map[string]Status{classicalName: Supported, "SecP256r1MLKEM768": Unknown},
			prefersClassical, usedClassical, Inconclusive, false},
		{"one classical timed out", map[string]Status{hybridName: Supported, "secp256r1": Unknown},
			prefersHybrid, usedHybrid, Inconclusive, false},
		{"an unknown group does not hide proof", map[string]Status{hybridName: Supported, classicalName: Supported, "secp256r1": Unknown},
			prefersHybrid, usedHybrid, HybridPreferred, false},
		{"preference timed out", map[string]Status{classicalName: Supported}, Preference{Detail: "timeout"}, usedClassical,
			Inconclusive, false},
		{"all timed out", map[string]Status{hybridName: Unknown, classicalName: Unknown}, Preference{}, failed, Inconclusive, false},
		{"refused and no handshake", nil, refused, failed, Inconclusive, false},
		{"refused and preference unknown", nil, Preference{}, completed(tls.VersionTLS12, tls.X25519), Inconclusive, false},

		// Disagreements.
		{"handshake failed", both, prefersHybrid, failed, Inconclusive, true},
		{"handshake fell to 1.2", both, prefersHybrid, completed(tls.VersionTLS12, tls.X25519), Inconclusive, true},
		{"handshake used another group", both, prefersHybrid, usedClassical, Inconclusive, true},
		{"prefers a refused group", map[string]Status{classicalName: Supported}, prefersHybrid, usedHybrid, Inconclusive, true},
		{"refuses all groups together", both, refused, usedHybrid, Inconclusive, true},
		{"picks after refusing all", nil, prefersHybrid, usedHybrid, Inconclusive, true},
		{"handshake works with a refused group", nil, refused, usedHybrid, Inconclusive, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := classify(observed(test.statuses), test.preference, test.confirm)
			if got.class != test.class || got.conflict != test.conflict {
				t.Errorf("got %s, conflict %v (%s); want %s, conflict %v",
					got.class, got.conflict, got.reason, test.class, test.conflict)
			}
			if got.class == Inconclusive && (got.reason == "" || got.preferred != "") {
				t.Errorf("inconclusive needs a reason and no preferred group: %+v", got)
			}
		})
	}
}
