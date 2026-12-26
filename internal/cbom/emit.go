package cbom

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"quantalens/internal/probe"
)

// Options are what the results do not say.
type Options struct {
	ToolVersion string
	Notice      string
	Timestamp   time.Time // left out when zero, so that equal scans give equal bytes
}

// Build makes one protocol asset for each result and one algorithm asset for
// each key exchange group and certificate signature that was seen. Components
// are sorted by bom-ref. A target may appear only once.
func Build(results []probe.Result, options Options) (BOM, error) {
	bom := BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Tools: Tools{Components: []Component{{Type: "application", Name: "quantalens", Version: options.ToolVersion}}},
			Properties: []Property{
				{"quantalens:certificate-verification", "off"},
				{"quantalens:notice", options.Notice},
			},
		},
	}
	if !options.Timestamp.IsZero() {
		bom.Metadata.Timestamp = options.Timestamp.UTC().Format(time.RFC3339)
	}

	algorithms := map[string]Component{}
	seen := map[string]bool{}
	for _, result := range results {
		ref := "tls:" + result.Target
		if seen[ref] {
			return BOM{}, fmt.Errorf("cbom: target %s appears twice", result.Target)
		}
		seen[ref] = true
		var refs []string
		add := func(asset Component) {
			algorithms[asset.BOMRef] = asset
			refs = append(refs, asset.BOMRef)
		}
		proven := false
		for _, group := range result.Groups {
			if group.Status == probe.Supported {
				proven = true
				add(keyExchange(group.Name, group.Hybrid))
			}
		}
		// secp521r1 is not probed. A completed handshake is what shows it.
		if result.Class == probe.ClassicalOnly && result.PreferredGroup != "" && !proven {
			add(keyExchange(result.PreferredGroup, false))
		}
		if name := result.Confirm.CertSignature; name != "" {
			if name == "0" { // crypto/x509 does not know it
				name = "unknown"
			}
			add(algorithm(name, AlgorithmProperties{Primitive: "signature"}))
		}
		slices.Sort(refs)
		bom.Components = append(bom.Components, endpoint(ref, result, proven, refs))
	}
	bom.Components = append(bom.Components, slices.Collect(maps.Values(algorithms))...)
	slices.SortFunc(bom.Components, func(a, b Component) int { return cmp.Compare(a.BOMRef, b.BOMRef) })
	return bom, nil
}

func algorithm(name string, properties AlgorithmProperties) Component {
	return Component{
		Type:             "cryptographic-asset",
		BOMRef:           "alg:" + name,
		Name:             name,
		CryptoProperties: &CryptoProperties{AssetType: "algorithm", AlgorithmProperties: &properties},
	}
}

func keyExchange(name string, hybrid bool) Component {
	if hybrid {
		return algorithm(name, AlgorithmProperties{Primitive: "kem"})
	}
	curve := name
	if name == "X25519" {
		curve = "curve25519"
	}
	return algorithm(name, AlgorithmProperties{Primitive: "key-agree", Curve: curve})
}

func endpoint(ref string, result probe.Result, proven bool, refs []string) Component {
	// The version is stated only when something showed it.
	var version string
	switch result.Class {
	case probe.HybridPreferred, probe.HybridNotPreferred, probe.HybridOnly, probe.ClassicalOnly:
		version = "1.3"
	case probe.NoTLS13:
		version = strings.TrimPrefix(result.Confirm.Version, "TLS ")
	default:
		if proven {
			version = "1.3"
		}
	}
	properties := []Property{
		{PropClass, string(result.Class)},
		{PropConflict, strconv.FormatBool(result.Conflict)},
	}
	if result.PreferredGroup != "" {
		properties = append(properties, Property{PropPreferredGroup, result.PreferredGroup})
	}
	if result.Reason != "" {
		properties = append(properties, Property{PropReason, result.Reason})
	}
	for _, group := range result.Groups {
		if group.Status == probe.Unknown {
			properties = append(properties, Property{PropUnknownGroup, group.Name})
		}
	}
	slices.SortFunc(properties, func(a, b Property) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Value, b.Value))
	})
	return Component{
		Type:   "cryptographic-asset",
		BOMRef: ref,
		Name:   result.Target,
		CryptoProperties: &CryptoProperties{
			AssetType:          "protocol",
			ProtocolProperties: &ProtocolProperties{Type: "tls", Version: version, CryptoRefArray: refs},
		},
		Evidence:   &Evidence{Occurrences: []Occurrence{{Location: result.Target}}},
		Properties: properties,
	}
}

// Write writes the document as indented JSON.
func Write(w io.Writer, bom BOM) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(bom)
}
