// Package cbom writes scan results as a CycloneDX 1.6 cryptography bill of
// materials.
//
// Experimental. Not audited. Not for production use.
package cbom

// SpecVersion is the CycloneDX version that is written.
const SpecVersion = "1.6"

// Property names. The diff reads them back.
const (
	PropClass          = "quantalens:class"
	PropPreferredGroup = "quantalens:preferred-group"
	PropConflict       = "quantalens:conflict"
	PropReason         = "quantalens:reason"
	PropUnknownGroup   = "quantalens:unknown-group"
)

// The structs below hold only the parts of CycloneDX that are written. The
// order of their fields is the order in the file.

// BOM is one document.
type BOM struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    Metadata    `json:"metadata"`
	Components  []Component `json:"components"`
}

// Metadata says what wrote the document.
type Metadata struct {
	Timestamp  string     `json:"timestamp,omitempty"`
	Tools      Tools      `json:"tools"`
	Properties []Property `json:"properties"`
}

// Tools lists the writers.
type Tools struct {
	Components []Component `json:"components"`
}

// Component is a tool or a cryptographic asset.
type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

// CryptoProperties describe one asset: a protocol or an algorithm.
type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *ProtocolProperties  `json:"protocolProperties,omitempty"`
}

// AlgorithmProperties describe a key exchange group or a signature.
type AlgorithmProperties struct {
	Primitive string `json:"primitive"`
	Curve     string `json:"curve,omitempty"`
}

// ProtocolProperties describe the TLS service of one endpoint.
type ProtocolProperties struct {
	Type           string   `json:"type"`
	Version        string   `json:"version,omitempty"`
	CryptoRefArray []string `json:"cryptoRefArray,omitempty"`
}

// Evidence says where an asset was seen.
type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

// Occurrence is one place.
type Occurrence struct {
	Location string `json:"location"`
}

// Property is a name and value of our own.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
