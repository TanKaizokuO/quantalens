// Package diff compares two CycloneDX cryptography inventories and says
// whether the newer one lost something.
//
// An inventory is untrusted input. What cannot be understood is an error, never
// an empty inventory.
//
// Experimental. Not audited. Not for production use.
package diff

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"quantalens/internal/cbom"
	"quantalens/internal/probe"
)

// maxSize is the largest inventory that is read.
const maxSize = 10 << 20

// Inventory is what the comparison needs from one file.
type Inventory struct {
	// endpoints are the protocol assets with a quantalens class, by bom-ref.
	endpoints map[string]endpoint
	// refs are all bom-refs in the file.
	refs map[string]bool
	// algorithms are all algorithm assets, by normalised name.
	algorithms map[string]string
	// unattached counts the algorithm and protocol assets that belong to no
	// endpoint. They can only be compared by name.
	unattached int
}

type endpoint struct {
	class      probe.Class
	preferred  string
	reason     string
	algorithms map[string]string // those it refers to, by normalised name
}

type document struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Components  []component `json:"components"`
}

type component struct {
	BOMRef           string `json:"bom-ref"`
	Name             string `json:"name"`
	CryptoProperties struct {
		AssetType          string `json:"assetType"`
		ProtocolProperties struct {
			CryptoRefArray []string `json:"cryptoRefArray"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
	Properties []cbom.Property `json:"properties"`
	Components []component     `json:"components"`
}

// Load reads one inventory from a file.
func Load(name string) (Inventory, error) {
	file, err := os.Open(name)
	if err != nil {
		return Inventory{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return Inventory{}, err
	}
	return parse(data)
}

func parse(data []byte) (Inventory, error) {
	if len(data) > maxSize {
		return Inventory{}, fmt.Errorf("larger than %d bytes", maxSize)
	}
	// This decoder refuses a name that appears twice in an object, bytes that
	// are not UTF-8 and anything behind the document. Names are case sensitive.
	var everything any
	if err := jsonv2.Unmarshal(data, &everything); err != nil {
		return Inventory{}, fmt.Errorf("not a JSON document: %w", err)
	}
	inventory := Inventory{endpoints: map[string]endpoint{}, refs: map[string]bool{}, algorithms: map[string]string{}}
	if err := collectRefs(everything, inventory.refs); err != nil {
		return Inventory{}, err
	}
	var doc document
	if err := jsonv2.Unmarshal(data, &doc); err != nil {
		return Inventory{}, fmt.Errorf("not a CycloneDX document: %w", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return Inventory{}, errors.New("not a CycloneDX document: bomFormat is not CycloneDX")
	}
	if doc.SpecVersion != cbom.SpecVersion {
		return Inventory{}, fmt.Errorf("CycloneDX %q is not read, only %s", doc.SpecVersion, cbom.SpecVersion)
	}
	if err := inventory.add(doc.Components); err != nil {
		return Inventory{}, err
	}
	if len(inventory.endpoints) == 0 && len(inventory.algorithms) == 0 {
		return Inventory{}, errors.New("holds no endpoint and no algorithm, so there is nothing to compare")
	}
	return inventory, nil
}

// collectRefs notes every bom-ref, wherever it is, and refuses one that is used
// twice.
func collectRefs(value any, refs map[string]bool) error {
	switch v := value.(type) {
	case map[string]any:
		for key, member := range v {
			if key == "bom-ref" {
				ref, ok := member.(string)
				if !ok || ref == "" {
					return errors.New("a bom-ref is not a text")
				}
				if refs[ref] {
					return fmt.Errorf("bom-ref %q is used twice", ref)
				}
				refs[ref] = true
			}
			if err := collectRefs(member, refs); err != nil {
				return err
			}
		}
	case []any:
		for _, element := range v {
			if err := collectRefs(element, refs); err != nil {
				return err
			}
		}
	}
	return nil
}

func (inventory *Inventory) add(components []component) error {
	var all []component
	var flatten func([]component)
	flatten = func(list []component) {
		for _, c := range list {
			all = append(all, c)
			flatten(c.Components)
		}
	}
	flatten(components)

	names := map[string]string{} // bom-ref of an algorithm to its name
	for _, c := range all {
		if c.CryptoProperties.AssetType != "algorithm" {
			continue
		}
		if normalise(c.Name) == "" {
			return fmt.Errorf("algorithm %q has no name", c.BOMRef)
		}
		inventory.algorithms[normalise(c.Name)] = c.Name
		if c.BOMRef != "" {
			names[c.BOMRef] = c.Name
		}
	}

	attached := map[string]bool{}
	for _, c := range all {
		var class, preferred, reason string
		classes := 0
		for _, property := range c.Properties {
			switch property.Name {
			case cbom.PropClass:
				class = property.Value
				classes++
			case cbom.PropPreferredGroup:
				preferred = property.Value
			case cbom.PropReason:
				reason = property.Value
			}
		}
		if classes == 0 {
			if c.CryptoProperties.AssetType == "protocol" {
				inventory.unattached++
			}
			continue
		}
		e := endpoint{class: probe.Class(class), preferred: preferred, reason: reason, algorithms: map[string]string{}}
		switch {
		case classes > 1:
			return fmt.Errorf("%q has more than one class", c.BOMRef)
		case c.BOMRef == "":
			return fmt.Errorf("an endpoint named %q has no bom-ref", c.Name)
		case c.CryptoProperties.AssetType != "protocol":
			return fmt.Errorf("%q has a class but is not a protocol asset", c.BOMRef)
		}
		for _, ref := range c.CryptoProperties.ProtocolProperties.CryptoRefArray {
			name, ok := names[ref]
			if !ok {
				return fmt.Errorf("%q refers to %q, which is no algorithm in this file", c.BOMRef, ref)
			}
			attached[ref] = true
			e.algorithms[normalise(name)] = name
		}
		switch e.class {
		case probe.HybridPreferred, probe.HybridNotPreferred, probe.HybridOnly:
			if !e.postQuantum() {
				return fmt.Errorf("%q is %s but refers to no hybrid group", c.BOMRef, class)
			}
		case probe.ClassicalOnly, probe.NoTLS13:
			if e.postQuantum() {
				return fmt.Errorf("%q is %s but refers to a hybrid group", c.BOMRef, class)
			}
		case probe.Inconclusive:
		default:
			return fmt.Errorf("%q has the unknown class %q", c.BOMRef, class)
		}
		inventory.endpoints[c.BOMRef] = e
	}
	for _, c := range all {
		if c.CryptoProperties.AssetType == "algorithm" && !attached[c.BOMRef] {
			inventory.unattached++
		}
	}
	return nil
}

// normalise makes "ML-KEM-768", "mlkem768" and "MLKEM_768" the same name.
func normalise(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
}

// isPostQuantumKEM says whether a normalised name is a post-quantum key
// exchange. Kyber is the name of the drafts before ML-KEM.
func isPostQuantumKEM(name string) bool {
	return strings.Contains(name, "mlkem") || strings.Contains(name, "kyber")
}

func (e endpoint) postQuantum() bool {
	for name := range e.algorithms {
		if isPostQuantumKEM(name) {
			return true
		}
	}
	return false
}
